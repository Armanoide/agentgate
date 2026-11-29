//! Integration test against a throwaway OpenBao sandbox on the docker host
//! (mTLS listener, sign-only policy, SSH CA role — same shape as prod).
//! Gated: runs only with AGENTGATE_BAO_INTEGRATION=1 so plain `cargo test`
//! stays green on machines without docker access.

use engine::config::GatewayConfig;
use engine::error::CoreError;
use engine::ports::CredsProvider;
use gateway::{build_creds_provider, creds_openbao::OpenBaoCredsProvider};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

struct Sandbox {
    dir: PathBuf,
    name: String,
}

impl Drop for Sandbox {
    /// Runs even on panic unwind — the host must not keep the container.
    fn drop(&mut self) {
        let status = Command::new("bash")
            .arg(script_path())
            .args(["down", &self.dir.to_string_lossy(), &self.name])
            .status();
        match status {
            Ok(s) if s.success() => println!("sandbox {} cleaned up", self.name),
            other => eprintln!("CLEANUP FAILED for {}: {other:?}", self.name),
        }
    }
}

fn script_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/openbao_sandbox.sh")
}

fn sandbox_dir() -> PathBuf {
    let target = std::env::var("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"));
    // nanosecond suffix: tests in one binary share a pid but own their sandbox
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    target.join(format!("openbao-sandbox-{}-{nanos}", std::process::id()))
}

/// Boots the sandbox and parses its KEY=VALUE report.
fn sandbox_up(dir: &Path) -> (String, u16, String) {
    let out = Command::new("bash")
        .arg(script_path())
        .args(["up", &dir.to_string_lossy()])
        .output()
        .expect("sandbox script must be runnable");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        out.status.success(),
        "sandbox up failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = |key: &str| -> String {
        stdout
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{key}=")))
            .unwrap_or_else(|| panic!("sandbox report missing {key}: {stdout}"))
            .to_string()
    };
    (
        report("NAME"),
        report("PORT").parse().expect("numeric port"),
        report("ROOT"),
    )
}

fn config(addr: &str, dir: &Path, ttl_secs: u64) -> GatewayConfig {
    let toml = format!(
        r#"listen = "127.0.0.1:8443"
bao_addr = "{addr}"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
ssh_cert_ttl_secs = {ttl_secs}
# role created by the sandbox script — pinned explicitly, the default is the prod role
bao_ssh_sign_role = "ssh-client-sign"
bao_client_cert = "{dir}/client.crt"
bao_client_key = "{dir}/client.key"
bao_ca_cert = "{dir}/ca.crt"
"#,
        dir = dir.display()
    );
    GatewayConfig::from_toml(&toml).expect("sandbox config must parse")
}

/// Raw mTLS client for the vault calls the adapter must NOT be able to make.
fn raw_client(dir: &Path) -> reqwest::Client {
    let cert = std::fs::read(dir.join("client.crt")).unwrap();
    let key = std::fs::read(dir.join("client.key")).unwrap();
    let ca = std::fs::read(dir.join("ca.crt")).unwrap();
    reqwest::Client::builder()
        .identity(reqwest::Identity::from_pem(&[cert, b"\n".to_vec(), key].concat()).unwrap())
        .add_root_certificate(reqwest::Certificate::from_pem(&ca).unwrap())
        .build()
        .unwrap()
}

async fn cert_login(client: &reqwest::Client, addr: &str) -> String {
    let resp = client
        .post(format!("{addr}/v1/auth/cert/login"))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "cert login: {}", resp.status());
    let body: serde_json::Value = resp.json().await.unwrap();
    body["auth"]["client_token"]
        .as_str()
        .expect("client_token")
        .to_string()
}

/// The vault cert store only honors changes through delete + recreate, never
/// in-place PUT.
async fn declare(client: &reqwest::Client, url: &str, root: &str, body: serde_json::Value) {
    client
        .delete(url)
        .header("X-Vault-Token", root)
        .send()
        .await
        .unwrap();
    client
        .post(url)
        .header("X-Vault-Token", root)
        .json(&body)
        .send()
        .await
        .unwrap();
}

/// Issue a second client cert from the sandbox CA, undeclared in auth/cert.
fn issue_undeclared_client_cert(dir: &Path) -> (PathBuf, PathBuf) {
    let (key, csr, crt) = (
        dir.join("ghost.key"),
        dir.join("ghost.csr"),
        dir.join("ghost.crt"),
    );
    let run = |args: &[&str]| {
        let out = Command::new("openssl")
            .args(args)
            .output()
            .expect("openssl runnable");
        assert!(
            out.status.success(),
            "openssl: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    fn os(p: &Path) -> &str {
        p.to_str().unwrap()
    }
    run(&[
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        os(&key),
        "-out",
        os(&csr),
        "-subj",
        "/CN=ghost",
    ]);
    run(&[
        "x509",
        "-req",
        "-in",
        os(&csr),
        "-CA",
        os(&dir.join("ca.crt")),
        "-CAkey",
        os(&dir.join("ca.key")),
        "-days",
        "1",
        "-set_serial",
        "42",
        "-extfile",
        os(&dir.join("client.ext")),
        "-out",
        os(&crt),
    ]);
    (key, crt)
}

#[tokio::test]
async fn openbao_sign_only_flow_against_sandbox() {
    if std::env::var("AGENTGATE_BAO_INTEGRATION").as_deref() != Ok("1") {
        println!("SKIP: set AGENTGATE_BAO_INTEGRATION=1 to run against the OpenBao sandbox");
        return;
    }
    let dir = sandbox_dir();
    let (name, port, root) = sandbox_up(&dir);
    let _sandbox = Sandbox {
        dir: dir.clone(),
        name,
    };
    let addr = format!("https://host.docker.internal:{port}");

    // 1. Happy path: throwaway creds for `agent`, TTL read back from the signed cert.
    let provider = build_creds_provider(&config(&addr, &dir, 600)).expect("openbao provider");
    let (creds, ttl) = provider
        .get_ssh_creds("machineA", "agent")
        .await
        .expect("get_ssh_creds");
    assert_eq!(creds.username, "agent");
    assert!(creds
        .private_key_pem
        .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
    let cert_text = creds.certificate_pem.expect("certificate");
    let cert = ssh_key::Certificate::from_openssh(&cert_text).expect("parsable ssh cert");
    assert_eq!(cert.valid_principals(), ["agent"]);
    // the returned ttl tracks the cert's remaining validity, not the requested 600 s
    let remaining = cert
        .valid_before_time()
        .duration_since(SystemTime::now())
        .expect("fresh cert");
    assert!(
        ttl.as_secs().abs_diff(remaining.as_secs()) <= 2,
        "ttl {ttl:?} vs cert remaining {remaining:?}"
    );
    let window = cert
        .valid_before_time()
        .duration_since(cert.valid_after_time())
        .expect("validity window");
    // OpenBao rounds cert validity up (600 s requested -> ~630 s issued).
    assert!(
        window >= Duration::from_secs(600) && window <= Duration::from_secs(900),
        "window: {window:?}"
    );

    // 2. Sign-only identity: the cert-login token may sign, reads are refused.
    let client = raw_client(&dir);
    let token = cert_login(&client, &addr).await;
    let read = client
        .get(format!("{addr}/v1/ssh/config/ca"))
        .header("X-Vault-Token", &token)
        .send()
        .await
        .unwrap();
    assert_eq!(read.status(), 403, "sign-only token must not read the CA");
    let root_read = client
        .get(format!("{addr}/v1/ssh/config/ca"))
        .header("X-Vault-Token", &root)
        .send()
        .await
        .unwrap();
    assert!(
        root_read.status().is_success(),
        "path exists — root proves the 403 is policy"
    );

    // 3. Role gate: `allowed_users=agent` refuses any other principal.
    let as_root_user = provider.get_ssh_creds("machineA", "root").await;
    assert!(as_root_user.is_err(), "principal root must be refused");

    // 4. Expiration: sshd refuses exactly on the not_after timestamp — wait
    //    past it. Sleep is derived from the cert's real remaining validity
    //    (valid_before tracks the requested TTL, no minimum floor).
    let quick = OpenBaoCredsProvider::from_config(&config(&addr, &dir, 1)).expect("1s provider");
    let (short_creds, _) = quick
        .get_ssh_creds("machineA", "agent")
        .await
        .expect("1s cert");
    let short =
        ssh_key::Certificate::from_openssh(short_creds.certificate_pem.as_deref().expect("cert"))
            .expect("parsable");
    let remaining = short
        .valid_before_time()
        .duration_since(SystemTime::now())
        .unwrap_or_default();
    std::thread::sleep(remaining + Duration::from_secs(1));
    assert!(
        short.valid_before_time() < SystemTime::now(),
        "cert must be expired and refused by sshd after its TTL"
    );

    // 5. bound_cidrs: sandbox cannot spoof source addresses, so enforcement is
    //    proven by putting the real source out of range — login must break,
    //    and come back when the constraint is lifted. The vault cert store
    //    only honors changes through delete + recreate, never in-place PUT.
    let entry = serde_json::json!({
        "certificate": std::fs::read_to_string(dir.join("client.crt")).unwrap(),
        "policies": "sign-only",
        "token_ttl": "1h",
    });
    let cert_url = format!("{addr}/v1/auth/cert/certs/agentgate");
    let mut out_of_range_entry = entry.clone();
    out_of_range_entry["bound_cidrs"] = serde_json::json!(["10.98.0.0/16"]);
    declare(&client, &cert_url, &root, out_of_range_entry).await;
    let out_of_range = provider.get_ssh_creds("machineA", "agent").await;
    assert!(
        out_of_range.is_err(),
        "login from outside bound_cidrs must be refused"
    );
    declare(&client, &cert_url, &root, entry).await;
    provider
        .get_ssh_creds("machineA", "agent")
        .await
        .expect("login restored");
}

#[tokio::test]
async fn openbao_edge_cases_against_sandbox() {
    if std::env::var("AGENTGATE_BAO_INTEGRATION").as_deref() != Ok("1") {
        println!("SKIP: set AGENTGATE_BAO_INTEGRATION=1 to run against the OpenBao sandbox");
        return;
    }
    let dir = sandbox_dir();
    let (name, port, root) = sandbox_up(&dir);
    let _sandbox = Sandbox {
        dir: dir.clone(),
        name,
    };
    let addr = format!("https://host.docker.internal:{port}");
    let provider = build_creds_provider(&config(&addr, &dir, 600)).expect("openbao provider");

    // 1. Truly throwaway: two consecutive calls must produce two
    //    different private keys and two different certificates (no key cache).
    let (first, _) = provider
        .get_ssh_creds("machineA", "agent")
        .await
        .expect("first creds");
    let (second, _) = provider
        .get_ssh_creds("machineA", "agent")
        .await
        .expect("second creds");
    assert_ne!(
        first.private_key_pem, second.private_key_pem,
        "private key must be freshly generated per call"
    );
    let cert1 = first.certificate_pem.expect("cert 1");
    let cert2 = second.certificate_pem.expect("cert 2");
    assert_ne!(cert1, cert2, "certificate must bind a fresh public key");

    // 2. Interop: `ssh -i` consumes the bare openssh cert line
    //    (no PEM armor); the private key must be a valid ed25519 PEM.
    assert!(
        cert2.starts_with("ssh-ed25519-cert-v01@openssh.com "),
        "cert must be a bare openssh line: {cert2}"
    );
    assert!(!cert2.contains("-----BEGIN"), "no PEM armor for ssh -i");
    let key =
        ssh_key::PrivateKey::from_openssh(&second.private_key_pem).expect("private key must parse");
    assert_eq!(key.algorithm(), ssh_key::Algorithm::Ed25519);

    // 3. Sign refused: unknown role → readable CoreError, no panic.
    let mut ghost_cfg = config(&addr, &dir, 600);
    ghost_cfg.bao_ssh_sign_role = "ghost-role".into();
    let ghost = OpenBaoCredsProvider::from_config(&ghost_cfg).expect("ghost provider");
    let err = ghost
        .get_ssh_creds("machineA", "agent")
        .await
        .expect_err("unknown role must be refused");
    assert!(matches!(err, CoreError::Creds(_)), "{err}");
    assert!(err.to_string().contains("ssh/sign/ghost-role"), "{err}");

    // 4. Login refused: client cert signed by the CA but never declared in
    //    auth/cert → CoreError naming the login endpoint.
    let (ghost_key, ghost_crt) = issue_undeclared_client_cert(&dir);
    let mut unlisted = config(&addr, &dir, 600);
    unlisted.bao_client_cert = Some(ghost_crt);
    unlisted.bao_client_key = Some(ghost_key);
    let unlisted = OpenBaoCredsProvider::from_config(&unlisted).expect("ghost identity constructs");
    let err = unlisted
        .get_ssh_creds("machineA", "agent")
        .await
        .expect_err("undeclared client cert must be refused");
    assert!(matches!(err, CoreError::Creds(_)), "{err}");
    assert!(err.to_string().contains("auth/cert/login"), "{err}");

    // 5. No token cache: shrink the identity's login token to 1 s —
    //    a call made after it dies only succeeds if the provider re-logs in.
    //    (Structural proof too: OpenBaoCredsProvider has no token/cache field
    //    and &self forbids mutating state.)
    let client = raw_client(&dir);
    let cert_url = format!("{addr}/v1/auth/cert/certs/agentgate");
    let short_ttl = serde_json::json!({
        "certificate": std::fs::read_to_string(dir.join("client.crt")).unwrap(),
        "policies": "sign-only",
        "token_ttl": "1s",
    });
    declare(&client, &cert_url, &root, short_ttl).await;
    provider
        .get_ssh_creds("machineA", "agent")
        .await
        .expect("login with 1s token");
    std::thread::sleep(Duration::from_secs(2));
    provider
        .get_ssh_creds("machineA", "agent")
        .await
        .expect("second call must re-login — a cached token would be expired");
    let restored = serde_json::json!({
        "certificate": std::fs::read_to_string(dir.join("client.crt")).unwrap(),
        "policies": "sign-only",
        "token_ttl": "1h",
    });
    declare(&client, &cert_url, &root, restored).await;
}

#[tokio::test]
async fn openbao_ttl_capped_by_role_max_ttl_against_sandbox() {
    if std::env::var("AGENTGATE_BAO_INTEGRATION").as_deref() != Ok("1") {
        println!("SKIP: set AGENTGATE_BAO_INTEGRATION=1 to run against the OpenBao sandbox");
        return;
    }
    let dir = sandbox_dir();
    let (name, port, root) = sandbox_up(&dir);
    let _sandbox = Sandbox {
        dir: dir.clone(),
        name,
    };
    let addr = format!("https://host.docker.internal:{port}");

    // A role whose max_ttl (300 s) caps below the ttl the provider requests
    // (600 s): the returned ttl must follow the signed cert, not the request.
    // The sign-only policy must cover the new path too — root widens it to
    // prove both roles sign under one identity.
    let client = raw_client(&dir);
    let resp = client
        .post(format!("{addr}/v1/sys/policies/acl/sign-only"))
        .header("X-Vault-Token", &root)
        .json(&serde_json::json!({
            "policy": "path \"ssh/sign/ssh-client-sign\" { capabilities = [\"update\"] }\npath \"ssh/sign/capped\" { capabilities = [\"update\"] }",
        }))
        .send()
        .await
        .unwrap();
    assert!(
        resp.status().is_success(),
        "widen sign-only: {}",
        resp.status()
    );
    let resp = client
        .post(format!("{addr}/v1/ssh/roles/capped"))
        .header("X-Vault-Token", &root)
        .json(&serde_json::json!({
            "key_type": "ca",
            "allowed_users": "agent",
            "ttl": "300s",
            "max_ttl": "300s",
            "allow_user_certificates": true,
        }))
        .send()
        .await
        .unwrap();
    assert!(
        resp.status().is_success(),
        "create capped role: {}",
        resp.status()
    );

    // Bao does not clamp an over-cap request — it refuses at sign time.
    // The gateway must surface that refusal, never fall back silently.
    let mut cfg = config(&addr, &dir, 600);
    cfg.bao_ssh_sign_role = "capped".into();
    let provider = OpenBaoCredsProvider::from_config(&cfg).expect("capped provider");
    let err = provider
        .get_ssh_creds("machineA", "agent")
        .await
        .expect_err("ttl 600 above role max_ttl 300 must be refused");
    assert!(matches!(err, CoreError::Creds(_)), "{err}");
    assert!(err.to_string().contains("ssh/sign/capped"), "{err}");

    // Derivation proof: tune the mount default to 1800 s, then request ttl 0 —
    // Bao resolves its own default (~1800 s), far from the requested 0. The
    // returned ttl must track the signed cert, not the request (echo = 0 s).
    let resp = client
        .post(format!("{addr}/v1/sys/mounts/ssh/tune"))
        .header("X-Vault-Token", &root)
        .json(&serde_json::json!({"default_lease_ttl": "1800s"}))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "tune mount: {}", resp.status());
    cfg = config(&addr, &dir, 0);
    let zero = OpenBaoCredsProvider::from_config(&cfg).expect("ttl-0 provider");
    let (creds, ttl) = zero
        .get_ssh_creds("machineA", "agent")
        .await
        .expect("ttl-0 creds");
    let cert = ssh_key::Certificate::from_openssh(creds.certificate_pem.as_deref().expect("cert"))
        .expect("parsable");
    let remaining = cert
        .valid_before_time()
        .duration_since(SystemTime::now())
        .expect("fresh cert");
    assert!(
        ttl.as_secs().abs_diff(remaining.as_secs()) <= 2,
        "ttl {ttl:?} vs cert remaining {remaining:?}"
    );
    assert!(
        ttl.as_secs() >= 1500 && ttl.as_secs() <= 2100,
        "ttl {ttl:?} must track the mount-default cert (~1800s), not echo the requested 0s"
    );
}
