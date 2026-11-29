//! Integration test against a throwaway Redis sandbox on the dind sandbox
//! (redis:7, same shape as prod's sidecar). Gated: runs only with
//! AGENTGATE_REQUESTS_INTEGRATION=1 so plain `cargo test` stays green on
//! machines without docker access.

use agentgate_core::config::GatewayConfig;
use agentgate_core::model::{ApprovalRequest, Level};
use agentgate_core::request::request_key;
use agentgate_gateway::build_approval_store;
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
        agent: "opencode".into(),
        target_host: "node1".into(),
        family: "docker restart".into(),
        level: Level::L3,
        command_raw: command_raw.into(),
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
        .arg(request_key("opencode", "docker restart", "node1"))
        .query_async(&mut conn)
        .await
        .expect("GET");
    let payload = stored.expect("request must be visible in Redis");
    let json: serde_json::Value = serde_json::from_str(&payload).expect("payload is json");
    assert_eq!(json["agent"], "opencode");
    assert_eq!(json["target_host"], "node1");
    assert_eq!(json["family"], "docker restart");
    assert_eq!(json["level"], "L3");
    assert_eq!(json["command_raw"], "docker restart nginx");

    // 3b. the same store reads the request back — the console/CLI path
    let fetched = store
        .get("opencode", "docker restart", "node1")
        .await
        .expect("get")
        .expect("request must read back");
    assert_eq!(fetched.agent, "opencode");
    assert_eq!(fetched.target_host, "node1");
    assert_eq!(fetched.family, "docker restart");
    assert_eq!(fetched.level, Level::L3);
    assert_eq!(fetched.command_raw, "docker restart nginx");

    let missing = store
        .get("opencode", "systemctl restart", "node1")
        .await
        .expect("get");
    assert!(missing.is_none(), "unknown scope must read as None");

    // 3c. delete closes the request — and is idempotent
    store
        .delete("opencode", "docker restart", "node1")
        .await
        .expect("delete");
    let after = store
        .get("opencode", "docker restart", "node1")
        .await
        .expect("get");
    assert!(after.is_none(), "deleted request must not be visible");
    store
        .delete("opencode", "docker restart", "node1")
        .await
        .expect("delete is idempotent");

    // 4. a short TTL request expires on its own — a fresh scope re-creates
    //    once the first one lapses (1s TTL, 2s wait — Redis kills the request
    //    on its own either way)
    let short = ApprovalRequest {
        family: "systemctl restart".into(),
        command_raw: "systemctl restart nginx".into(),
        ..request("systemctl restart nginx")
    };
    assert!(
        store
            .create(&short, Duration::from_secs(1))
            .await
            .expect("create short-lived request"),
        "first submission in its scope must create"
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        store
            .create(&short, Duration::from_secs(60))
            .await
            .expect("create after expiry"),
        "an expired request must be re-creatable"
    );
}
