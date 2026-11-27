//! Integration test against a throwaway Redis sandbox on the dind sandbox
//! (redis:7, same shape as prod's sidecar). Gated: runs only with
//! AGENTGATE_REDIS_INTEGRATION=1 so plain `cargo test` stays green on
//! machines without docker access.

use agentgate_core::config::GatewayConfig;
use agentgate_core::error::CoreError;
use agentgate_core::grant::{decode_grant, encode_grant, grant_key};
use agentgate_core::model::Grant;
use agentgate_gateway::build_grant_store;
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
    // nanosecond suffix: tests in one binary share a pid but own their sandbox
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    target.join(format!("redis-sandbox-{}-{nanos}", std::process::id()))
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

#[tokio::test]
async fn redis_grant_store_against_sandbox() {
    if std::env::var("AGENTGATE_REDIS_INTEGRATION").as_deref() != Ok("1") {
        println!("SKIP: set AGENTGATE_REDIS_INTEGRATION=1 to run against the Redis sandbox");
        return;
    }
    let dir = sandbox_dir();
    let (name, port) = sandbox_up(&dir);
    let _sandbox = Sandbox {
        dir: dir.clone(),
        name,
    };
    let addr = format!("dind:{port}");
    let store = build_grant_store(&config(&addr)).expect("redis grant store");

    let grant = Grant {
        agent: "opencode".into(),
        family: "docker restart".into(),
        target_host: "node1".into(),
    };

    // 1. put → check: the grant is present with a real remaining TTL ≤ asked.
    store
        .put(&grant, Duration::from_secs(60))
        .await
        .expect("put");
    let remaining = store
        .check("opencode", "docker restart", "node1")
        .await
        .expect("check")
        .expect("grant present after put");
    assert!(
        remaining > Duration::ZERO && remaining <= Duration::from_secs(60),
        "remaining {remaining:?} must be in (0, 60s]"
    );

    // 2. Format readable by the signer: raw GET of the contract key,
    //    decoded with core's own decode — proves same keys, same format.
    let mut raw = redis::Client::open(format!("redis://{addr}"))
        .expect("raw client")
        .get_multiplexed_async_connection()
        .await
        .expect("raw connection");
    let value: String = redis::cmd("GET")
        .arg(grant_key("opencode", "docker restart", "node1"))
        .query_async(&mut raw)
        .await
        .expect("raw GET");
    assert_eq!(
        decode_grant(&value).expect("stored value must decode"),
        grant
    );

    // 3. Sub-second TTL: EX 0 is refused by Redis — put must fail-closed,
    //    never land a grant with an undocumented TTL.
    let err = store
        .put(&grant, Duration::from_millis(500))
        .await
        .expect_err("sub-second TTL must fail");
    assert!(matches!(err, CoreError::GrantStore(_)), "{err}");

    // 4. Expiry: Redis-native TTL kills the grant on its own — check after
    //    the 1s TTL must be None with no delete from us.
    let ephemeral = Grant {
        agent: "opencode".into(),
        family: "rm file".into(),
        target_host: "node1".into(),
    };
    store
        .put(&ephemeral, Duration::from_secs(1))
        .await
        .expect("put 1s");
    // workspace tokio lacks the "time" feature — a blocking sleep is the
    // honest wait here; Redis kills the grant on its own either way
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(
        store
            .check("opencode", "rm file", "node1")
            .await
            .expect("check"),
        None,
        "grant must be gone after its 1s TTL"
    );

    // 5. A raw SET without EX (hand-rolled or buggy writer): the key exists
    //    but has no TTL — check must answer None, not a stale Some.
    redis::cmd("SET")
        .arg(grant_key("opencode", "docker restart", "node1"))
        .arg(encode_grant(&grant))
        .query_async::<()>(&mut raw)
        .await
        .expect("raw SET without EX");
    assert_eq!(
        store
            .check("opencode", "docker restart", "node1")
            .await
            .expect("check"),
        None,
        "no-TTL key must read as no valid grant"
    );

    // 6. Fail-closed proof: FLUSHALL wipes the sandbox (safe — throwaway),
    //    check must answer None, not an error and not a stale Some.
    store
        .put(&grant, Duration::from_secs(60))
        .await
        .expect("re-put");
    redis::cmd("FLUSHALL")
        .query_async::<()>(&mut raw)
        .await
        .expect("FLUSHALL on throwaway sandbox");
    assert_eq!(
        store
            .check("opencode", "docker restart", "node1")
            .await
            .expect("check"),
        None,
        "check must be None on a wiped store"
    );
}
