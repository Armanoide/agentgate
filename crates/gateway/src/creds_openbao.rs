//! OpenBao adapter for the `CredsProvider` port. The gateway authenticates
//! with its unique mTLS client certificate (`agentgate` identity, sign-only
//! policy), generates a throwaway ed25519 keypair in memory, and has the
//! OpenBao SSH CA sign a short-lived client certificate. Zero keys at rest:
//! the private key never touches disk, the cert dies with its TTL.

use application::ports::CredsProvider;
use async_trait::async_trait;
use domain::config::{CredsProviderKind, GatewayConfig};
use domain::error::CoreError;
use domain::model::SshCreds;
use ssh_key::LineEnding;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// HTTPS client pinned to the vault CA, presenting the gateway client cert
/// on every request (the mTLS listener demands it for login *and* sign).
pub struct OpenBaoCredsProvider {
    http: reqwest::Client,
    addr: String,
    sign_role: String,
    cert_ttl_secs: u64,
}

impl OpenBaoCredsProvider {
    /// Build from gateway config; the three `bao_*` paths are mandatory for
    /// this provider and fail loudly when absent.
    pub fn from_config(config: &GatewayConfig) -> Result<Self, CoreError> {
        let cert = read_pem(&config.bao_client_cert, "bao_client_cert")?;
        let key = read_pem(&config.bao_client_key, "bao_client_key")?;
        let ca = read_pem(&config.bao_ca_cert, "bao_ca_cert")?;

        let identity = reqwest::Identity::from_pem(&[cert, b"\n".to_vec(), key].concat())
            .map_err(|e| CoreError::Creds(format!("client identity from pem: {e}")))?;
        let http = reqwest::Client::builder()
            .identity(identity)
            .add_root_certificate(
                reqwest::Certificate::from_pem(&ca)
                    .map_err(|e| CoreError::Creds(format!("vault CA pem: {e}")))?,
            )
            // pinning: bao_ca_cert is the only trust anchor — webpki roots stay off
            .tls_built_in_root_certs(false)
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| CoreError::Creds(format!("https client: {e}")))?;

        Ok(Self {
            http,
            addr: config.bao_addr.trim_end_matches('/').to_string(),
            sign_role: config.bao_ssh_sign_role.clone(),
            cert_ttl_secs: config.ssh_cert_ttl_secs,
        })
    }

    /// `POST /v1/auth/cert/login` — the client cert is presented by TLS, so
    /// the body is empty. Returns the short-lived sign-only token.
    async fn login(&self) -> Result<String, CoreError> {
        let body = self
            .post(&format!("{}/v1/auth/cert/login", self.addr), None)
            .await?;
        body.get("auth")
            .and_then(|auth| auth.get("client_token"))
            .and_then(|token| token.as_str())
            .map(str::to_string)
            .ok_or_else(|| CoreError::Creds("cert login: no client_token in response".into()))
    }

    /// `POST /v1/ssh/sign/<role>` — the CA signs `public_key` for `user`.
    /// The role's `allowed_users` is the hard gate on principals.
    async fn sign_ssh_key(
        &self,
        token: &str,
        user: &str,
        public_key_openssh: &str,
    ) -> Result<String, CoreError> {
        let payload = serde_json::json!({
            "public_key": public_key_openssh,
            // comma-separated string in the vault ssh API, not an array
            "valid_principals": user,
            "ttl": format!("{}s", self.cert_ttl_secs),
        });
        let body = self
            .post(
                &format!("{}/v1/ssh/sign/{}", self.addr, self.sign_role),
                Some((token, payload)),
            )
            .await?;
        let signed = body
            .get("data")
            .and_then(|data| data.get("signed_key"))
            .and_then(|key| key.as_str())
            .ok_or_else(|| CoreError::Creds("ssh sign: no signed_key in response".into()))?;
        // vault returns the bare openssh line — exactly what `ssh -i` consumes, no armor.
        Ok(format!("{}\n", signed.trim()))
    }

    /// One POST, one JSON answer; non-2xx carries status + body excerpt so
    /// refusals stay debuggable.
    async fn post(
        &self,
        url: &str,
        authed: Option<(&str, serde_json::Value)>,
    ) -> Result<serde_json::Value, CoreError> {
        let mut req = self.http.post(url);
        if let Some((token, payload)) = authed {
            req = req.header("X-Vault-Token", token).json(&payload);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| CoreError::Creds(format!("POST {url}: {e}")))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| CoreError::Creds(format!("POST {url} body: {e}")))?;
        if !status.is_success() {
            return Err(CoreError::Creds(format!(
                "POST {url} -> {status}: {}",
                text.chars().take(300).collect::<String>()
            )));
        }
        serde_json::from_str(&text).map_err(|e| CoreError::Creds(format!("POST {url} json: {e}")))
    }
}

/// Throwaway ed25519 keypair, memory only — freed when the caller drops it.
fn generate_throwaway_keypair() -> Result<(String, String), CoreError> {
    let key = ssh_key::PrivateKey::random(&mut rand_core::OsRng, ssh_key::Algorithm::Ed25519)
        .map_err(|e| CoreError::Creds(format!("ed25519 keygen: {e}")))?;
    let private_pem = key
        .to_openssh(LineEnding::LF)
        .map_err(|e| CoreError::Creds(format!("private key pem: {e}")))?;
    let public_openssh = key
        .public_key()
        .to_openssh()
        .map_err(|e| CoreError::Creds(format!("public key openssh: {e}")))?;
    Ok((private_pem.to_string(), public_openssh))
}

fn read_pem(path: &Option<PathBuf>, field: &str) -> Result<Vec<u8>, CoreError> {
    let path: &Path = path.as_deref().ok_or_else(|| {
        CoreError::Config(format!("{field} is required for the openbao provider"))
    })?;
    std::fs::read(path).map_err(|e| CoreError::Config(format!("{field} {}: {e}", path.display())))
}

#[async_trait]
impl CredsProvider for OpenBaoCredsProvider {
    async fn ping(&self) -> Result<(), CoreError> {
        let url = format!("{}/v1/sys/health", self.addr);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| CoreError::Creds(format!("GET {url}: {e}")))?;
        // single-node vault: only 200 counts as healthy (standby 429 is an error)
        let status = resp.status();
        if status == reqwest::StatusCode::OK {
            Ok(())
        } else {
            Err(CoreError::Creds(format!("bao health -> {status}")))
        }
    }

    /// Full flow, mirroring the prod wrapper: cert login → throwaway keypair
    /// → CA signature for `user` → creds + the signed cert's real TTL. The
    /// target host is not part of the vault call — gating lives in the role
    /// and the jail.
    async fn get_ssh_creds(
        &self,
        target_host: &str,
        user: &str,
    ) -> Result<(SshCreds, Duration), CoreError> {
        tracing::debug!(target_host, user, "requesting throwaway ssh cert");
        let token = self.login().await?;
        let (private_key_pem, public_key_openssh) = generate_throwaway_keypair()?;
        let certificate_pem = self.sign_ssh_key(&token, user, &public_key_openssh).await?;
        // real TTL off the cert: the role's max_ttl can cap below what we asked for
        let cert = ssh_key::Certificate::from_openssh(&certificate_pem)
            .map_err(|e| CoreError::Creds(format!("signed cert parse: {e}")))?;
        // a cert already expired at parse time (clock skew) degrades to a
        // zero TTL — fail-closed, never an error
        let ttl = cert
            .valid_before_time()
            .duration_since(SystemTime::now())
            .unwrap_or_default();
        Ok((
            SshCreds {
                username: user.to_string(),
                private_key_pem,
                certificate_pem: Some(certificate_pem),
            },
            ttl,
        ))
    }
}

/// One config line selects the backend; unimplemented providers refuse at
/// construction with an explicit message (the interface exists, not the impl).
pub fn build_creds_provider(config: &GatewayConfig) -> Result<Box<dyn CredsProvider>, CoreError> {
    match config.creds_provider {
        CredsProviderKind::OpenBao => Ok(Box::new(OpenBaoCredsProvider::from_config(config)?)),
        other => Err(CoreError::Creds(format!(
            "creds provider {other:?} is not implemented — only openbao is available"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_with_provider(provider: &str) -> GatewayConfig {
        let toml = format!(
            r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
creds_provider = "{provider}"
"#
        );
        GatewayConfig::from_toml(&toml).expect("config must parse")
    }

    #[test]
    fn unimplemented_providers_refuse_at_construction() {
        for provider in ["local", "bitwarden", "infisical"] {
            let err = match build_creds_provider(&config_with_provider(provider)) {
                Ok(_) => panic!("{provider} must not construct"),
                Err(e) => e,
            };
            let msg = err.to_string();
            assert!(msg.contains("not implemented"), "{provider}: {msg}");
        }
    }

    #[test]
    fn openbao_without_cert_paths_is_a_config_error() {
        let err = match build_creds_provider(&config_with_provider("openbao")) {
            Ok(_) => panic!("openbao without cert paths must not construct"),
            Err(e) => e,
        };
        assert!(matches!(err, CoreError::Config(_)), "{err}");
        assert!(err.to_string().contains("bao_client_cert"), "{err}");
    }

    #[test]
    fn missing_cert_file_is_a_config_error_naming_the_path() {
        let mut cfg = config_with_provider("openbao");
        cfg.bao_client_cert = Some(PathBuf::from("/nonexistent/agentgate-client.crt"));
        let err = match build_creds_provider(&cfg) {
            Ok(_) => panic!("missing cert file must not construct"),
            Err(e) => e,
        };
        assert!(matches!(err, CoreError::Config(_)), "{err}");
        assert!(
            err.to_string()
                .contains("/nonexistent/agentgate-client.crt"),
            "{err}"
        );
    }

    // Self-signed throwaway fixture — construction only, the vault behind it
    // is a closed port: no docker, no sandbox needed for this failure path.
    const DEAD_CERT: &str = r#"-----BEGIN CERTIFICATE-----
MIIBfzCCASWgAwIBAgIUMUbkn4PdlPLbKwxHh4floaVuFY4wCgYIKoZIzj0EAwIw
FTETMBEGA1UEAwwKZGVhZC12YXVsdDAeFw0yNjExMjcwMDA5MzdaFw0zNjExMjQw
MDA5MzdaMBUxEzARBgNVBAMMCmRlYWQtdmF1bHQwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAASFh56C7/D9rJ5LeyVK9FqbKO4EHu31lqrmkurQoCDz1jnCqYDfXmlu
Hf1ojDudnH0xUT8jkpvrrU8KvxoSU6Mro1MwUTAdBgNVHQ4EFgQUO5VZNG3hEdmt
I9zeStSDhgzHc7UwHwYDVR0jBBgwFoAUO5VZNG3hEdmtI9zeStSDhgzHc7UwDwYD
VR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiEAti1+MLbItdtbiF2h5/dO
BBevsKeVyL56aGSbQBym70YCIDHy4jHj1DKWZ9LMQgkaPYmA8IGW7sy5vo69GvA4
6Km+
-----END CERTIFICATE-----"#;

    const DEAD_KEY: &str = r#"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgPVrc4WkU4O2z+kvh
t2wJVQthLGeyk3llnRvWhsJuPEShRANCAASFh56C7/D9rJ5LeyVK9FqbKO4EHu31
lqrmkurQoCDz1jnCqYDfXmluHf1ojDudnH0xUT8jkpvrrU8KvxoSU6Mr
-----END PRIVATE KEY-----"#;

    #[tokio::test]
    async fn unreachable_vault_yields_bounded_creds_error() {
        let dir = std::env::temp_dir().join(format!("agentgate-dead-bao-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("client.crt"), DEAD_CERT).unwrap();
        std::fs::write(dir.join("client.key"), DEAD_KEY).unwrap();
        std::fs::write(dir.join("ca.crt"), DEAD_CERT).unwrap();
        let addr = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!(
                "https://127.0.0.1:{}",
                listener.local_addr().unwrap().port()
            )
        }; // listener dropped — nothing listens on that port anymore
        let toml = format!(
            r#"listen = "127.0.0.1:8443"
bao_addr = "{addr}"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
bao_client_cert = "{d}/client.crt"
bao_client_key = "{d}/client.key"
bao_ca_cert = "{d}/ca.crt"
"#,
            d = dir.display()
        );
        let cfg = GatewayConfig::from_toml(&toml).expect("config must parse");
        let provider = build_creds_provider(&cfg).expect("valid pems must construct");
        let start = std::time::Instant::now();
        let err = provider
            .get_ssh_creds("host1", "agent")
            .await
            .expect_err("dead vault must fail, not panic");
        let elapsed = start.elapsed();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(matches!(err, CoreError::Creds(_)), "{err}");
        assert!(err.to_string().contains("auth/cert/login"), "{err}");
        // the client carries a 10 s timeout — failure must be bounded, never a hang
        assert!(
            elapsed < Duration::from_secs(10),
            "unbounded wait: {elapsed:?}"
        );
    }

    // Regression: the error-body excerpt is truncated by *chars*, not bytes —
    // a byte slice at 300 would land inside the rocket and panic the gateway.
    #[tokio::test]
    async fn non_ascii_error_body_is_truncated_to_300_chars_without_panic() {
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        }; // listener dropped — node owns the port from here on
        let script = std::env::temp_dir().join(format!("agentgate-utf8-body-{port}.js"));
        std::fs::write(
            &script,
            format!(
                "const http=require('http');\nhttp.createServer((req,res)=>{{res.writeHead(500,{{'Content-Type':'text/plain; charset=utf-8'}});res.write('x'+'\\u{{1F680}}'.repeat(250)+'\\u00e9'.repeat(60)+'ENDMARKER');res.end();}}).listen({port});\n"
            ),
        )
        .unwrap();
        let mut server = std::process::Command::new("node")
            .arg(&script)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("node server must spawn");
        for _ in 0..50 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }

        let dir = std::env::temp_dir().join(format!("agentgate-utf8-bao-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("client.crt"), DEAD_CERT).unwrap();
        std::fs::write(dir.join("client.key"), DEAD_KEY).unwrap();
        std::fs::write(dir.join("ca.crt"), DEAD_CERT).unwrap();
        let toml = format!(
            r#"listen = "127.0.0.1:8443"
bao_addr = "http://127.0.0.1:{port}"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
bao_client_cert = "{d}/client.crt"
bao_client_key = "{d}/client.key"
bao_ca_cert = "{d}/ca.crt"
"#,
            d = dir.display()
        );
        let cfg = GatewayConfig::from_toml(&toml).expect("config must parse");
        let provider = build_creds_provider(&cfg).expect("provider must construct");

        let err = provider
            .get_ssh_creds("host1", "agent")
            .await
            .expect_err("HTTP 500 must yield an error, not a panic");

        // teardown before asserts — nothing leaks when an assert fails
        server.kill().unwrap();
        server.wait().unwrap();
        std::fs::remove_file(&script).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();

        assert!(matches!(err, CoreError::Creds(_)), "{err}");
        let msg = err.to_string();
        // body is 320 chars; the excerpt keeps exactly the first 300
        let expected = format!("x{}{}", "🚀".repeat(250), "é".repeat(49));
        assert_eq!(expected.chars().count(), 300, "fixture is 300 chars");
        assert!(
            msg.ends_with(&expected),
            "excerpt must be the first 300 chars: {msg}"
        );
        assert!(!msg.contains("ENDMARKER"), "body must be truncated: {msg}");
    }
}
