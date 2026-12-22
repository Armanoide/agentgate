//! Integration test against throwaway Redis + Postgres sandboxes on the dind
//! sandbox — exercises `application::decisions::run_approve` / `run_deny`
//! (not the CLI binary) against real stores, real Redis TTL and real Postgres
//! decision rows. Ignored by default; run with `cargo test -- --include-ignored`
//! (needs Docker).

use application::decisions::{run_approve, run_deny, ApproveArgs, DenyArgs};
use domain::config::GatewayConfig;
use domain::grant::DEFAULT_GRANT_TTL;
use domain::model::{ApprovalRequest, Level};
use domain::request::REQUEST_TTL;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use stores::{build_approval_store, build_grant_store, build_log_store, migrate};
use tokio_postgres::NoTls;

struct Sandbox {
    dir: PathBuf,
    name: String,
    script: &'static str,
}

impl Drop for Sandbox {
    /// Runs even on panic unwind — the dind host must not keep the container.
    fn drop(&mut self) {
        let status = Command::new("bash")
            .arg(script_path(self.script))
            .args(["down", &self.dir.to_string_lossy(), &self.name])
            .status();
        match status {
            Ok(s) if s.success() => println!("sandbox {} cleaned up", self.name),
            other => eprintln!("CLEANUP FAILED for {}: {other:?}", self.name),
        }
    }
}

fn script_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../gateway/tests")
        .join(name)
}

fn sandbox_host() -> String {
    std::env::var("AGENTGATE_TEST_HOST").unwrap_or_else(|_| "dind".into())
}

fn sandbox_dir(kind: &str) -> PathBuf {
    let target = std::env::var("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"));
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    target.join(format!("cli-{kind}-sandbox-{}-{nanos}", std::process::id()))
}

fn sandbox_up(dir: &Path, script: &str) -> (String, u16) {
    let out = Command::new("bash")
        .arg(script_path(script))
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

fn config(redis_addr: &str, pg_addr: &str) -> GatewayConfig {
    let toml = format!(
        r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "{pg_addr}"
redis_addr = "{redis_addr}"
signer_socket = "/run/agentgate/signer.sock"
"#
    );
    GatewayConfig::from_toml(&toml).expect("sandbox config must parse")
}

async fn raw_decisions(pg_addr: &str) -> Vec<(String, String, Option<i32>)> {
    let url = format!("postgres://agentgate@{pg_addr}/agentgate");
    let mut cfg = url.parse::<tokio_postgres::Config>().expect("config");
    cfg.connect_timeout(Duration::from_secs(2));
    let (client, connection) = cfg.connect(NoTls).await.expect("connect");
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            println!("pg connection closed: {e}");
        }
    });
    let rows = client
        .query(
            "SELECT outcome, decided_by, grant_ttl_seconds FROM decisions ORDER BY ts ASC, id ASC",
            &[],
        )
        .await
        .expect("raw decision read");
    rows.iter()
        .map(|r| {
            let outcome: String = r.get(0);
            let decided_by: String = r.get(1);
            let grant_ttl: Option<i32> = r.get(2);
            (outcome, decided_by, grant_ttl)
        })
        .collect()
}

#[tokio::test]
#[ignore = "sandbox test — run with --include-ignored (needs Docker)"]
async fn approve_places_grant_and_journals_approved_decision_with_sandbox_stores() {
    let redis_dir = sandbox_dir("redis");
    let pg_dir = sandbox_dir("pg");
    let (redis_name, redis_port) = sandbox_up(&redis_dir, "redis_sandbox.sh");
    let (pg_name, pg_port) = sandbox_up(&pg_dir, "postgres_sandbox.sh");
    let _redis = Sandbox {
        dir: redis_dir,
        name: redis_name,
        script: "redis_sandbox.sh",
    };
    let _pg = Sandbox {
        dir: pg_dir,
        name: pg_name,
        script: "postgres_sandbox.sh",
    };

    let host = sandbox_host();
    let redis_addr = format!("{host}:{redis_port}");
    let pg_addr = format!("{host}:{pg_port}");
    let config = config(&redis_addr, &pg_addr);
    migrate(&config).await.expect("schema migrates");

    let approvals = build_approval_store(&config).expect("approval store");
    let grants = build_grant_store(&config).expect("grant store");
    let logs = build_log_store(&config).expect("log store");

    let request = ApprovalRequest {
        id: None,
        agent: "agent1".into(),
        target_host: "host1".into(),
        family: "docker restart".into(),
        level: Level::LDanger,
        command_raw: "docker restart nginx".into(),
        host_key: "".into(),
        created_at: None,
    };
    approvals
        .create(&request, REQUEST_TTL)
        .await
        .expect("create request");

    let args = ApproveArgs {
        agent: "agent1".into(),
        family: "docker restart".into(),
        host: "host1".into(),
    };
    run_approve(
        &*approvals,
        &*grants,
        &*logs,
        &args,
        "",
        "operatorA",
        DEFAULT_GRANT_TTL,
    )
    .await
    .expect("approve must succeed with an open request");

    // the grant is in Redis
    let ttl = grants
        .check("agent1", "docker restart", "host1")
        .await
        .expect("grant check")
        .expect("grant must be placed");
    assert!(
        ttl > DEFAULT_GRANT_TTL - Duration::from_secs(60) && ttl <= DEFAULT_GRANT_TTL,
        "grant TTL ~5 min (remaining {ttl:?})"
    );

    // the decision is in Postgres
    let decisions = raw_decisions(&pg_addr).await;
    assert_eq!(decisions.len(), 1, "one decision row");
    assert_eq!(decisions[0].0, "approved");
    assert_eq!(decisions[0].1, "operatorA");
    assert_eq!(decisions[0].2, Some(DEFAULT_GRANT_TTL.as_secs() as i32));

    // the request is gone — a re-approve cannot place a second grant
    assert!(
        approvals
            .get("agent1", "docker restart", "host1")
            .await
            .expect("get")
            .is_none(),
        "the approved request must be deleted"
    );
    let second = run_approve(
        &*approvals,
        &*grants,
        &*logs,
        &args,
        "",
        "operatorA",
        DEFAULT_GRANT_TTL,
    )
    .await;
    assert!(second.is_err(), "a re-approve must refuse");
    assert_eq!(second.unwrap_err().exit_code(), 6, "refused");
    let decisions = raw_decisions(&pg_addr).await;
    assert_eq!(decisions.len(), 1, "one decision row — never two");
}

async fn raw_deny_decisions(pg_addr: &str) -> Vec<(String, String, Option<String>, Option<i32>)> {
    let url = format!("postgres://agentgate@{pg_addr}/agentgate");
    let mut cfg = url.parse::<tokio_postgres::Config>().expect("config");
    cfg.connect_timeout(Duration::from_secs(2));
    let (client, connection) = cfg.connect(NoTls).await.expect("connect");
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            println!("pg connection closed: {e}");
        }
    });
    let rows = client
        .query(
            "SELECT outcome, decided_by, reason, grant_ttl_seconds FROM decisions ORDER BY ts ASC, id ASC",
            &[],
        )
        .await
        .expect("raw decision read");
    rows.iter()
        .map(|r| {
            let outcome: String = r.get(0);
            let decided_by: String = r.get(1);
            let reason: Option<String> = r.get(2);
            let grant_ttl: Option<i32> = r.get(3);
            (outcome, decided_by, reason, grant_ttl)
        })
        .collect()
}

#[tokio::test]
#[ignore = "sandbox test — run with --include-ignored (needs Docker)"]
async fn deny_journals_denied_decision_with_motif_and_closes_request() {
    let redis_dir = sandbox_dir("redis");
    let pg_dir = sandbox_dir("pg");
    let (redis_name, redis_port) = sandbox_up(&redis_dir, "redis_sandbox.sh");
    let (pg_name, pg_port) = sandbox_up(&pg_dir, "postgres_sandbox.sh");
    let _redis = Sandbox {
        dir: redis_dir,
        name: redis_name,
        script: "redis_sandbox.sh",
    };
    let _pg = Sandbox {
        dir: pg_dir,
        name: pg_name,
        script: "postgres_sandbox.sh",
    };

    let host = sandbox_host();
    let redis_addr = format!("{host}:{redis_port}");
    let pg_addr = format!("{host}:{pg_port}");
    let config = config(&redis_addr, &pg_addr);
    migrate(&config).await.expect("schema migrates");

    let approvals = build_approval_store(&config).expect("approval store");
    let grants = build_grant_store(&config).expect("grant store");
    let logs = build_log_store(&config).expect("log store");

    let request = ApprovalRequest {
        id: None,
        agent: "agent1".into(),
        target_host: "host1".into(),
        family: "docker restart".into(),
        level: Level::LDanger,
        command_raw: "docker restart nginx".into(),
        host_key: "".into(),
        created_at: None,
    };
    approvals
        .create(&request, REQUEST_TTL)
        .await
        .expect("create request");

    let args = DenyArgs {
        agent: "agent1".into(),
        family: "docker restart".into(),
        host: "host1".into(),
        reason: "out of policy".into(),
    };
    run_deny(&*approvals, &*logs, &args, "", "operatorA")
        .await
        .expect("deny must succeed with an open request");

    let decisions = raw_deny_decisions(&pg_addr).await;
    assert_eq!(decisions.len(), 1, "one decision row");
    assert_eq!(decisions[0].0, "denied");
    assert_eq!(decisions[0].1, "operatorA");
    assert_eq!(decisions[0].2, Some("out of policy".to_string()));
    assert_eq!(decisions[0].3, None, "deny journals no grant TTL");

    // no grant is placed by a denial
    assert!(
        grants
            .check("agent1", "docker restart", "host1")
            .await
            .expect("grant check")
            .is_none(),
        "no grant without an approval"
    );

    // the request is gone — a re-deny cannot journal a second decision
    assert!(
        approvals
            .get("agent1", "docker restart", "host1")
            .await
            .expect("get")
            .is_none(),
        "the denied request must be deleted"
    );
    let second = run_deny(&*approvals, &*logs, &args, "", "operatorA").await;
    assert!(second.is_err(), "a re-deny must refuse");
    assert_eq!(second.unwrap_err().exit_code(), 6, "refused");
    let decisions = raw_deny_decisions(&pg_addr).await;
    assert_eq!(decisions.len(), 1, "one decision row — never two");
}

#[tokio::test]
#[ignore = "sandbox test — run with --include-ignored (needs Docker)"]
async fn approve_refuses_without_open_request() {
    let redis_dir = sandbox_dir("redis");
    let pg_dir = sandbox_dir("pg");
    let (redis_name, redis_port) = sandbox_up(&redis_dir, "redis_sandbox.sh");
    let (pg_name, pg_port) = sandbox_up(&pg_dir, "postgres_sandbox.sh");
    let _redis = Sandbox {
        dir: redis_dir,
        name: redis_name,
        script: "redis_sandbox.sh",
    };
    let _pg = Sandbox {
        dir: pg_dir,
        name: pg_name,
        script: "postgres_sandbox.sh",
    };

    let host = sandbox_host();
    let redis_addr = format!("{host}:{redis_port}");
    let pg_addr = format!("{host}:{pg_port}");
    let config = config(&redis_addr, &pg_addr);
    migrate(&config).await.expect("schema migrates");

    let approvals = build_approval_store(&config).expect("approval store");
    let grants = build_grant_store(&config).expect("grant store");
    let logs = build_log_store(&config).expect("log store");

    let args = ApproveArgs {
        agent: "agent1".into(),
        family: "docker restart".into(),
        host: "host1".into(),
    };
    let result = run_approve(
        &*approvals,
        &*grants,
        &*logs,
        &args,
        "",
        "operatorA",
        DEFAULT_GRANT_TTL,
    )
    .await;
    assert!(result.is_err(), "no open request must refuse");
    assert_eq!(result.unwrap_err().exit_code(), 6);
    assert!(
        grants
            .check("agent1", "docker restart", "host1")
            .await
            .expect("grant check")
            .is_none(),
        "no grant without a request"
    );
}
