//! Integration test against a throwaway OpenBao sandbox on the dind test daemon
//! (mTLS listener, sign-only policy, SSH CA role — same shape as prod).
//! Ignored by default; run with `cargo test -- --include-ignored` (needs Docker).

use domain::config::GatewayConfig;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

pub(crate) struct Sandbox {
    pub(crate) dir: PathBuf,
    pub(crate) name: String,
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

pub(crate) fn sandbox_host() -> String {
    std::env::var("AGENTGATE_TEST_HOST").unwrap_or_else(|_| "dind".into())
}

pub(crate) fn sandbox_dir() -> PathBuf {
    let target = std::env::var("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"));
    // nanosecond suffix: tests in one binary share a pid but own their sandbox
    let nanos = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    target.join(format!("openbao-sandbox-{}-{nanos}", std::process::id()))
}

/// Boots the sandbox and parses its KEY=VALUE report.
pub(crate) fn sandbox_up(dir: &Path) -> (String, u16, String) {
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

pub(crate) fn config(addr: &str, dir: &Path, ttl_secs: u64) -> GatewayConfig {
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
pub(crate) fn raw_client(dir: &Path) -> reqwest::Client {
    let cert = std::fs::read(dir.join("client.crt")).unwrap();
    let key = std::fs::read(dir.join("client.key")).unwrap();
    let ca = std::fs::read(dir.join("ca.crt")).unwrap();
    reqwest::Client::builder()
        .identity(reqwest::Identity::from_pem(&[cert, b"\n".to_vec(), key].concat()).unwrap())
        .add_root_certificate(reqwest::Certificate::from_pem(&ca).unwrap())
        .build()
        .unwrap()
}

pub(crate) async fn cert_login(client: &reqwest::Client, addr: &str) -> String {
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
pub(crate) async fn declare(
    client: &reqwest::Client,
    url: &str,
    root: &str,
    body: serde_json::Value,
) {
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
pub(crate) fn issue_undeclared_client_cert(dir: &Path) -> (PathBuf, PathBuf) {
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
