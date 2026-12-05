//! Console user store against a throwaway Postgres 16 sandbox — proves
//! migration 0002 lands the `users` table and the adapter honors it, unique
//! username and concurrent-bootstrap atomicity included. Gated: runs only with
//! AGENTGATE_PG_INTEGRATION=1, same sandbox pattern as logs_postgres_integration.rs.

use db::{build_user_store, migrate};
use domain::config::GatewayConfig;
use domain::error::CoreError;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio_postgres::NoTls;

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
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/postgres_sandbox.sh")
}

fn sandbox_dir() -> PathBuf {
    let target = std::env::var("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"));
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    target.join(format!("console-pg-sandbox-{}-{nanos}", std::process::id()))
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

fn config(addr: &str) -> GatewayConfig {
    GatewayConfig::from_toml(&format!(
        r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "{addr}"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
"#
    ))
    .expect("sandbox config must parse")
}

async fn raw_connect(addr: &str) -> tokio_postgres::Client {
    let (raw, conn) =
        tokio_postgres::connect(&format!("postgres://agentgate@{addr}/agentgate"), NoTls)
            .await
            .expect("raw connection");
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            eprintln!("raw connection closed: {e}");
        }
    });
    raw
}

#[tokio::test]
async fn migration_0002_and_user_store_against_real_postgres() {
    if std::env::var("AGENTGATE_PG_INTEGRATION").as_deref() != Ok("1") {
        println!("SKIP: set AGENTGATE_PG_INTEGRATION=1 to run against the Postgres sandbox");
        return;
    }
    let dir = sandbox_dir();
    let (name, port) = sandbox_up(&dir);
    let _sandbox = Sandbox {
        dir: dir.clone(),
        name,
    };
    let addr = format!("dind:{port}");
    migrate(&config(&addr)).await.expect("schema migrates");

    let raw = raw_connect(&addr).await;
    let journalled: Vec<i32> = raw
        .query(
            "SELECT version FROM schema_migrations ORDER BY version",
            &[],
        )
        .await
        .expect("read migration journal")
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert!(
        journalled.contains(&2),
        "0002 must be journalled: {journalled:?}"
    );

    let columns: Vec<String> = raw
        .query(
            "SELECT column_name FROM information_schema.columns WHERE table_name = 'users' ORDER BY ordinal_position",
            &[],
        )
        .await
        .expect("read users shape")
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(columns, ["id", "username", "password_hash", "created_at"]);

    let store = build_user_store(&config(&addr)).expect("user store");
    assert_eq!(store.count().await.expect("count"), 0);

    // the hash arrives pre-computed — the adapter stores it verbatim
    let hash = application::console::hash_password("hunter42-pass").expect("argon2 hash");
    store
        .create("operator", &hash)
        .await
        .expect("first operator lands");
    assert_eq!(store.count().await.expect("count"), 1);
    assert_eq!(
        store
            .get_by_username("operator")
            .await
            .expect("read")
            .as_deref(),
        Some(hash.as_str()),
        "hash must round-trip byte-exact"
    );
    assert_eq!(store.get_by_username("ghost").await.expect("read"), None);

    // the unique constraint is real — a second row for the username fails
    let err = store
        .create("operator", &hash)
        .await
        .expect_err("duplicate username must be refused");
    assert!(matches!(err, CoreError::LogStore(_)), "{err}");

    // a second, differently-named account is storable (constraint is username-scoped)
    store
        .create("operator2", &hash)
        .await
        .expect("distinct username");
    assert_eq!(store.count().await.expect("count"), 2);
}

#[tokio::test]
async fn concurrent_bootstraps_on_an_empty_table_elect_one_operator() {
    if std::env::var("AGENTGATE_PG_INTEGRATION").as_deref() != Ok("1") {
        println!("SKIP: set AGENTGATE_PG_INTEGRATION=1 to run against the Postgres sandbox");
        return;
    }
    let dir = sandbox_dir();
    let (name, port) = sandbox_up(&dir);
    let _sandbox = Sandbox {
        dir: dir.clone(),
        name,
    };
    let addr = format!("dind:{port}");
    migrate(&config(&addr)).await.expect("schema migrates");

    let store = Arc::new(build_user_store(&config(&addr)).expect("user store"));
    let hash = application::console::hash_password("hunter42-pass").expect("argon2 hash");
    // four bootstraps with distinct usernames hit the empty table at once —
    // no unique constraint can save us here, only the lock does
    let racers: Vec<_> = (0..4)
        .map(|i| {
            let store = Arc::clone(&store);
            let hash = hash.clone();
            tokio::spawn(async move {
                store
                    .create_if_empty(&format!("operator{i}"), &hash)
                    .await
                    .expect("bootstrap must not error")
            })
        })
        .collect();

    let mut winners = 0;
    for racer in racers {
        if racer.await.expect("racer task must not panic") {
            winners += 1;
        }
    }
    assert_eq!(winners, 1, "exactly one bootstrap reports the win");
    assert_eq!(store.count().await.expect("count"), 1);
}
