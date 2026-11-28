//! Live signer against a throwaway Redis sandbox on the dind daemon — real
//! Unix socket round trips, real grants written with the raw wire contract
//! (`SET <grant_key> <encode_grant(..)> EX <ttl>`). Gated: runs only with
//! AGENTGATE_SIGNER_INTEGRATION=1 so plain `cargo test` stays green on
//! machines without docker access.

use agentgate_core::grant::{encode_grant, grant_key};
use agentgate_core::model::{Grant, SignatureRequest};
use agentgate_signer::{load_signing_key, payload, run, SignerConfig};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rand_core::OsRng;
use signature::Verifier;
use ssh_key::{Algorithm, PrivateKey};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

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

/// The signer reuses the gateway's sandbox script — same container shape.
fn script_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../agentgate-gateway/tests/redis_sandbox.sh")
}

fn sandbox_dir() -> PathBuf {
    let target = std::env::var("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"));
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    target.join(format!("signer-sandbox-{}-{nanos}", std::process::id()))
}

/// Boots the sandbox and parses its KEY=VALUE report.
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
        // tokio unlinks a bound listener, but not one that never got there
        let _ = std::fs::remove_file(&self.socket);
    }
}

fn request_json(agent: &str, family: &str, host: &str) -> serde_json::Value {
    serde_json::json!({
        "agent": agent,
        "family": family,
        "target_host": host,
        "host_key": HOST_KEY,
        "command_raw": CMD,
    })
}

/// One socket round trip: write a request line, read one response line.
async fn call(socket: &Path, body: &[u8]) -> serde_json::Value {
    let mut stream = UnixStream::connect(socket)
        .await
        .expect("connect signer socket");
    stream.write_all(body).await.expect("write request");
    // one line, one response — read_to_end would surface ECONNRESET when the
    // server refuses an oversized request and closes with bytes still in its
    // receive buffer
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await.expect("read response");
        if n == 0 {
            break;
        }
        if byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
    }
    serde_json::from_slice(&line).expect("json response")
}

async fn sign(socket: &Path, agent: &str, family: &str, host: &str) -> serde_json::Value {
    let mut body = serde_json::to_vec(&request_json(agent, family, host)).expect("request");
    body.push(b'\n');
    call(socket, &body).await
}

async fn put_grant(conn: &mut redis::aio::MultiplexedConnection, grant: &Grant, ex: u64) {
    redis::cmd("SET")
        .arg(grant_key(&grant.agent, &grant.family, &grant.target_host))
        .arg(encode_grant(grant))
        .arg("EX")
        .arg(ex)
        .query_async::<()>(conn)
        .await
        .expect("SET grant");
}

#[tokio::test]
async fn signer_signs_only_granted_scopes() {
    if std::env::var("AGENTGATE_SIGNER_INTEGRATION").as_deref() != Ok("1") {
        println!("SKIP: set AGENTGATE_SIGNER_INTEGRATION=1 to run against the Redis sandbox");
        return;
    }
    let dir = sandbox_dir();
    let (name, port) = sandbox_up(&dir);
    let _sandbox = Sandbox {
        dir: dir.clone(),
        name,
    };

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
    let socket = std::env::temp_dir().join(format!("ags-{}-{nanos}.sock", std::process::id()));
    let toml = format!(
        "socket_path = \"{}\"\nredis_addr = \"dind:{port}\"\nkey_path = \"{}\"\n",
        socket.display(),
        key_path.display()
    );
    let config = SignerConfig::from_toml(&toml).expect("sandbox config must parse");
    let _server = ServerGuard {
        server: tokio::spawn(run(config)),
        socket: socket.clone(),
    };

    // the redis connect below yields the runtime, which polls the signer
    // through its synchronous boot prefix (key load -> bind -> chmod)
    let mut redis = redis::Client::open(format!("redis://dind:{port}"))
        .expect("redis client")
        .get_multiplexed_async_connection()
        .await
        .expect("redis connect");

    // 1. valid grant → exactly one `signature` key, raw 64 bytes, verifying
    //    against the pubkey derived in-test over the exact payload; ceil of
    //    PTTL recovers the EX seconds, so the reconstructed ttl is exact.
    let request = SignatureRequest {
        agent: "opencode".into(),
        family: "docker restart".into(),
        target_host: "node1".into(),
        host_key: HOST_KEY.into(),
        command_raw: CMD.into(),
    };
    let grant = Grant {
        agent: "opencode".into(),
        family: "docker restart".into(),
        target_host: "node1".into(),
    };
    put_grant(&mut redis, &grant, 3600).await;
    let resp = sign(&socket, "opencode", "docker restart", "node1").await;
    assert_eq!(
        resp.as_object().expect("object response").len(),
        1,
        "success carries only `signature`: {resp}"
    );
    let raw = STANDARD
        .decode(resp["signature"].as_str().expect("signature string"))
        .expect("base64 signature");
    assert_eq!(raw.len(), 64);
    let sig = ssh_key::Signature::new(Algorithm::Ed25519, raw).expect("ed25519 sig");
    let pub_key = ssh_key::PublicKey::from_openssh(&public).expect("pubkey");
    // inherent PublicKey::verify is the sshsig flavor — call the raw trait
    Verifier::verify(&pub_key, &payload(&request, 3600), &sig)
        .expect("signature must verify at ttl=EX");

    // 2-5. wrong agent/family/host and absent grant → error, never a signature
    for (case, agent, family, host) in [
        ("wrong agent", "hermes", "docker restart", "node1"),
        ("wrong family", "opencode", "systemctl restart", "node1"),
        ("wrong host", "opencode", "docker restart", "node2"),
        ("no grant", "opencode", "rm file", "node1"),
    ] {
        let resp = sign(&socket, agent, family, host).await;
        assert!(resp.get("signature").is_none(), "{case}: {resp}");
        assert!(resp["error"].is_string(), "{case}: {resp}");
    }

    // 6. malformed line → refusal, and the signer keeps serving
    let resp = call(&socket, b"not json\n").await;
    assert!(resp["error"].is_string(), "malformed: {resp}");
    let resp = sign(&socket, "opencode", "docker restart", "node1").await;
    assert!(
        resp["signature"].is_string(),
        "signer must still serve after garbage: {resp}"
    );

    // 7. expired grant → refusal (EX 1, honest wait past the TTL)
    put_grant(&mut redis, &grant, 1).await;
    // yield instead of a blocking sleep — the signer tasks must be polled
    // while the grant expires, or the socket silently stalls behind a full
    // runtime loop
    let started = std::time::Instant::now();
    while started.elapsed() < Duration::from_secs(2) {
        tokio::task::yield_now().await;
    }
    let resp = sign(&socket, "opencode", "docker restart", "node1").await;
    assert!(resp.get("signature").is_none(), "expired: {resp}");
    assert!(resp["error"].is_string(), "expired: {resp}");

    // 8. oversized request → refused, never a hang; signer keeps serving
    let big = vec![b'a'; 70 * 1024];
    let resp = call(&socket, &big).await;
    assert_eq!(resp["error"], "request too large", "oversized: {resp}");
    // the case-7 grant expired — a fresh one is needed to prove the server
    // is still up
    put_grant(&mut redis, &grant, 3600).await;
    let resp = sign(&socket, "opencode", "docker restart", "node1").await;
    assert!(resp["signature"].is_string(), "after oversize: {resp}");
}

#[cfg(unix)]
fn temp_key(name: &str, bytes: &[u8], mode: u32) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = std::env::temp_dir().join(format!("agentgate-signer-{name}-{}", std::process::id()));
    std::fs::write(&path, bytes).expect("write temp key");
    std::fs::set_permissions(&path, PermissionsExt::from_mode(mode)).expect("chmod");
    path
}

#[cfg(unix)]
#[test]
fn world_readable_key_refuses_the_boot() {
    use std::os::unix::fs::PermissionsExt;
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).expect("keygen");
    let pem = key.to_openssh(ssh_key::LineEnding::LF).expect("pem");
    let path = temp_key("mode", pem.as_bytes(), 0o600);
    for mode in [0o644, 0o640, 0o604] {
        std::fs::set_permissions(&path, PermissionsExt::from_mode(mode)).expect("chmod");
        let err = load_signing_key(&path)
            .err()
            .unwrap_or_else(|| panic!("mode {mode:o} must be refused"));
        assert!(
            matches!(err, agentgate_core::error::CoreError::Config(_)),
            "{err}"
        );
    }
    std::fs::set_permissions(&path, PermissionsExt::from_mode(0o600)).expect("chmod");
    assert!(load_signing_key(&path).is_ok(), "0600 must load");
    std::fs::remove_file(&path).unwrap();
}

#[cfg(unix)]
#[test]
fn unparsable_key_refuses_the_boot() {
    let path = temp_key("garbage", b"not a key\n", 0o600);
    let err = load_signing_key(&path).expect_err("garbage must be refused");
    assert!(
        matches!(err, agentgate_core::error::CoreError::Config(_)),
        "{err}"
    );
    std::fs::remove_file(&path).unwrap();
}
