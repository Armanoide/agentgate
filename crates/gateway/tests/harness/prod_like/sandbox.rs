use std::path::{Path, PathBuf};
use std::process::Command as Shell;
use std::time::SystemTime;

pub(super) fn test_path(script: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/{script}"))
}

pub(super) fn sandbox_host() -> String {
    std::env::var("AGENTGATE_TEST_HOST").unwrap_or_else(|_| "dind".into())
}

pub(super) fn sandbox_dir(prefix: &str) -> PathBuf {
    let target = std::env::var("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"));
    let nanos = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    target.join(format!("{prefix}-sandbox-{}-{nanos}", std::process::id()))
}

pub(super) fn report<'a>(report: &'a [(String, String)], key: &str) -> &'a str {
    report
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .unwrap_or_else(|| panic!("sandbox report missing {key}: {report:?}"))
}

/// Runs a sandbox script's `up`, parses its KEY=VALUE report.
pub(super) fn sandbox_up(script: &str, dir: &Path, pubkey: Option<&str>) -> Vec<(String, String)> {
    let mut cmd = Shell::new("bash");
    cmd.arg(test_path(script))
        .args(["up", &dir.to_string_lossy()]);
    if let Some(key) = pubkey {
        cmd.arg(key);
    }
    let out = cmd.output().expect("sandbox script must be runnable");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        out.status.success(),
        "{script} up failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    stdout
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

pub(super) async fn fetch_ca_public_key(dir: &Path, addr: &str, root: &str) -> String {
    let cert = std::fs::read(dir.join("client.crt")).expect("client cert");
    let key = std::fs::read(dir.join("client.key")).expect("client key");
    let ca = std::fs::read(dir.join("ca.crt")).expect("ca cert");
    let client = reqwest::Client::builder()
        .identity(
            reqwest::Identity::from_pem(&[cert, b"\n".to_vec(), key].concat()).expect("identity"),
        )
        .add_root_certificate(reqwest::Certificate::from_pem(&ca).expect("root cert"))
        .tls_built_in_root_certs(false)
        .build()
        .expect("client builds");
    let resp = client
        .get(format!("{addr}/v1/ssh/config/ca"))
        .header("X-Vault-Token", root)
        .send()
        .await
        .unwrap_or_else(|e| panic!("ca fetch: {e}"));
    assert!(resp.status().is_success(), "ca fetch: {}", resp.status());
    let body: serde_json::Value = resp.json().await.expect("ca json");
    let key_line = body["data"]["public_key"]
        .as_str()
        .expect("public_key present")
        .trim()
        .to_string();
    assert!(
        key_line.starts_with("ssh-ed25519 "),
        "expected an ed25519 CA public key: {key_line}"
    );
    key_line
}
