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
mod tests;
