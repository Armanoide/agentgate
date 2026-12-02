//! Integration test against a throwaway Redis sandbox on the dind sandbox
//! (redis:7, same shape as prod's sidecar). Gated: runs only with
//! AGENTGATE_REQUESTS_INTEGRATION=1 so plain `cargo test` stays green on
//! machines without docker access.

use db::build_approval_store;
use engine::config::GatewayConfig;
use engine::model::{ApprovalRequest, Level};
use engine::request::request_key;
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
    target.join(format!("requests-sandbox-{}-{nanos}", std::process::id()))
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

fn config(addr: &str) -> GatewayConfig {
    let toml = format!(
        r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "{addr}"
signer_socket = "/run/agentgate/signer.sock"
"#
    );
    GatewayConfig::from_toml(&toml).expect("sandbox config must parse")
}

fn request(command_raw: &str) -> ApprovalRequest {
    ApprovalRequest {
        id: None,
        agent: "harnessA".into(),
        target_host: "machineA".into(),
        family: "docker restart".into(),
        level: Level::L3,
        command_raw: command_raw.into(),
        host_key: "".into(),
    }
}

#[tokio::test]
async fn approval_request_lifecycle_against_sandbox() {
    if std::env::var("AGENTGATE_REQUESTS_INTEGRATION").as_deref() != Ok("1") {
        println!("SKIP: set AGENTGATE_REQUESTS_INTEGRATION=1 to run against the sandbox");
        return;
    }
    let dir = sandbox_dir();
    let (name, port) = sandbox_up(&dir);
    let _sandbox = Sandbox {
        dir: dir.clone(),
        name,
    };
    let addr = format!("dind:{port}");
    let store = build_approval_store(&config(&addr)).expect("approval store");

    // 1. a fresh request is created and visible in Redis as the console reads it
    assert!(
        store
            .create(&request("docker restart nginx"), Duration::from_secs(300))
            .await
            .expect("create"),
        "first submission must create the request"
    );

    // 2. a second submission for the same scope — even a different command —
    //    does not duplicate the request (same scope, NX)
    assert!(
        !store
            .create(&request("docker restart other"), Duration::from_secs(300))
            .await
            .expect("create"),
        "same scope must not duplicate"
    );

    // 3. the stored payload is the request the gateway wrote — the console
    //    reads exactly these fields
    let client = redis::Client::open(format!("redis://{addr}")).expect("redis client");
    let mut conn = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect");
    let stored: Option<String> = redis::cmd("GET")
        .arg(request_key("harnessA", "docker restart", "machineA"))
        .query_async(&mut conn)
        .await
        .expect("GET");
    let payload = stored.expect("request must be visible in Redis");
    let json: serde_json::Value = serde_json::from_str(&payload).expect("payload is json");
    assert_eq!(json["agent"], "harnessA");
    assert_eq!(json["target_host"], "machineA");
    assert_eq!(json["family"], "docker restart");
    assert_eq!(json["level"], "L3");
    assert_eq!(json["command_raw"], "docker restart nginx");
    assert_eq!(json["host_key"], "");
    assert!(
        json["expires_at"].as_u64().unwrap() > 0,
        "the honest expiry must ride in the payload"
    );

    // 3b. the same store reads the request back — the console/CLI path
    let (fetched, expired) = store
        .get("harnessA", "docker restart", "machineA")
        .await
        .expect("get")
        .expect("request must read back");
    assert!(!expired, "a fresh request is not expired");
    assert_eq!(fetched.agent, "harnessA");
    assert_eq!(fetched.target_host, "machineA");
    assert_eq!(fetched.family, "docker restart");
    assert_eq!(fetched.level, Level::L3);
    assert_eq!(fetched.command_raw, "docker restart nginx");

    let missing = store
        .get("harnessA", "systemctl restart", "machineA")
        .await
        .expect("get");
    assert!(missing.is_none(), "unknown scope must read as None");

    // 3c. delete closes the request — and is idempotent
    store
        .delete("harnessA", "docker restart", "machineA")
        .await
        .expect("delete");
    let after = store
        .get("harnessA", "docker restart", "machineA")
        .await
        .expect("get");
    assert!(after.is_none(), "deleted request must not be visible");
    store
        .delete("harnessA", "docker restart", "machineA")
        .await
        .expect("delete is idempotent");

    // 4. the id→scope mapping: NX insert, resolve, delete on resolution
    assert_eq!(store.mapping_get("a7f2-9c3d").await.expect("get"), None);
    assert!(
        store
            .mapping_create("a7f2-9c3d", "harnessA", "docker restart", "machineA")
            .await
            .expect("mapping create"),
        "first insert must succeed"
    );
    assert!(
        !store
            .mapping_create("a7f2-9c3d", "harnessB", "cat", "machineB")
            .await
            .expect("mapping create"),
        "a colliding id must not overwrite"
    );
    assert_eq!(
        store.mapping_get("a7f2-9c3d").await.expect("get"),
        Some((
            "harnessA".into(),
            "docker restart".into(),
            "machineA".into()
        ))
    );
    store
        .mapping_delete("a7f2-9c3d")
        .await
        .expect("mapping delete");
    assert_eq!(store.mapping_get("a7f2-9c3d").await.expect("get"), None);
    store
        .mapping_delete("a7f2-9c3d")
        .await
        .expect("mapping delete is idempotent");
}
