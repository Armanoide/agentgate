//! Live gateway-side adapter against the real signer (in-process) on a
//! throwaway Redis sandbox on the dind daemon — real Unix socket round trips,
//! real grants written through the gateway's own `GrantStore` adapter.
//! Gated: runs only with AGENTGATE_SIGNER_CLIENT_INTEGRATION=1 so plain
//! `cargo test` stays green without docker access.

use agentgate_core::config::GatewayConfig;
use agentgate_core::error::CoreError;
use agentgate_core::model::{Grant, SignatureRequest};
use agentgate_gateway::build_grant_store;
use agentgate_gateway::signer_client::build_signer_client;
use agentgate_signer::{run, SignerConfig};
use rand_core::OsRng;
use signature::Verifier;
use ssh_key::{Algorithm, PrivateKey};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

const HOST_KEY: &str = "ssh-ed25519 AAAA_TEST node1";
const CMD: &str = "docker restart nginx";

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
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/redis_sandbox.sh")
}

fn sandbox_dir() -> PathBuf {
    let target = std::env::var("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"));
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    target.join(format!(
        "signer-client-sandbox-{}-{nanos}",
        std::process::id()
    ))
}

fn sandbox_up(dir: &Path) -> (String, u16) {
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
    )
}

struct ServerGuard {
    server: tokio::task::JoinHandle<Result<(), agentgate_core::error::CoreError>>,
    socket: PathBuf,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        self.server.abort();
        let _ = std::fs::remove_file(&self.socket);
    }
}

fn request() -> SignatureRequest {
    SignatureRequest {
        agent: "opencode".into(),
        family: "docker restart".into(),
        target_host: "node1".into(),
        host_key: HOST_KEY.into(),
        command_raw: CMD.into(),
    }
}

#[tokio::test]
async fn gateway_side_adapter_round_trips_through_the_real_signer() {
    if std::env::var("AGENTGATE_SIGNER_CLIENT_INTEGRATION").as_deref() != Ok("1") {
        println!("SKIP: set AGENTGATE_SIGNER_CLIENT_INTEGRATION=1 to run against the sandbox");
        return;
    }
    let dir = sandbox_dir();
    let (name, port) = sandbox_up(&dir);
    let _sandbox = Sandbox {
        dir: dir.clone(),
        name,
    };

    // real signing key, owner-only — the signer refuses anything else
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).expect("keygen");
    let public = key.public_key().to_openssh().expect("openssh");
    let key_path = dir.join("signer_ed25519");
    std::fs::write(
        &key_path,
        key.to_openssh(ssh_key::LineEnding::LF).expect("pem"),
    )
    .expect("write key");
    std::fs::set_permissions(
        &key_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .expect("chmod 0600");

    // unix socket paths are capped at SUN_LEN (108) — the target dir is too
    // long, so the socket lives in a short temp path beside it
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let socket = std::env::temp_dir().join(format!("ags-gw-{}-{nanos}.sock", std::process::id()));
    let signer_toml = format!(
        "socket_path = \"{}\"\nredis_addr = \"dind:{port}\"\nkey_path = \"{}\"\n",
        socket.display(),
        key_path.display()
    );
    let signer_config = SignerConfig::from_toml(&signer_toml).expect("sandbox config must parse");
    let _server = ServerGuard {
        server: tokio::spawn(run(signer_config)),
        socket: socket.clone(),
    };

    // the gateway side: a config with ONLY the socket — never a key.
    let gateway_toml = format!(
        r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "dind:{port}"
signer_socket = "{}"
"#,
        socket.display()
    );
    // inspection: no approval key may appear in the gateway's own config
    assert!(
        !gateway_toml.contains("key_path")
            && !gateway_toml.contains("signing_key")
            && !gateway_toml.contains("private_key"),
        "gateway config must carry no approval key: {gateway_toml}"
    );
    let gateway_config =
        GatewayConfig::from_toml(&gateway_toml).expect("gateway config must parse");
    let client = build_signer_client(&gateway_config).expect("client builds");
    let grant_store = build_grant_store(&gateway_config).expect("grant store builds");

    // 1. gateway-side adapter: grant written through the gateway's own
    //    GrantStore adapter → signature verifies against the signer's pubkey
    let grant = Grant {
        agent: "opencode".into(),
        family: "docker restart".into(),
        target_host: "node1".into(),
    };
    grant_store
        .put(&grant, Duration::from_secs(3600))
        .await
        .expect("put grant");
    // the signer signs the ttl it re-reads from Redis (ceil of PTTL), which
    // is within a second of the grant's EX — verify against the last few
    // plausible values rather than a literal
    let remaining = grant_store
        .check("opencode", "docker restart", "node1")
        .await
        .expect("check")
        .expect("grant must be visible");
    let raw = client
        .sign(&request())
        .await
        .expect("signature must succeed");
    assert_eq!(raw.len(), 64);
    let sig = ssh_key::Signature::new(Algorithm::Ed25519, raw).expect("ed25519 sig");
    let pub_key = ssh_key::PublicKey::from_openssh(&public).expect("pubkey");
    // inherent PublicKey::verify is the sshsig flavor — call the raw trait
    let ttl = (remaining.as_millis() as u64).div_ceil(1000).max(1);
    let verified = [ttl, ttl.saturating_sub(1), ttl.saturating_sub(2)]
        .iter()
        .any(|candidate| {
            Verifier::verify(
                &pub_key,
                &agentgate_signer::payload(&request(), *candidate),
                &sig,
            )
            .is_ok()
        });
    assert!(verified, "signature must verify for the signer's ttl");

    // 2. no grant → the adapter surfaces the signer's refusal
    let err = client
        .sign(&SignatureRequest {
            family: "rm file".into(),
            ..request()
        })
        .await
        .expect_err("missing grant must refuse");
    // the signer's exact refusal, not a generic error — the gateway surfaces it
    assert!(
        matches!(err, CoreError::Signer(ref m) if m.contains("grant missing or expired")),
        "{err}"
    );
}
