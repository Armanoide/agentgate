//! Integration test against a throwaway Postgres 16 sandbox on the dind
//! sandbox (postgres:16, same shape as prod's sidecar). Ignored by default;
//! run with `cargo test -- --include-ignored` (needs Docker).

use chrono::{DateTime, Utc};
use domain::config::GatewayConfig;
use domain::error::CoreError;
use domain::hash_chain::{Chain, ChainEntry, ChainError, GENESIS_HASH};
use domain::model::{
    CommandRecord, CommandStatus, DecisionOutcome, DecisionRecord, HistoryPage, HistoryRow, Level,
    LogFilter,
};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use stores::{build_log_store, migrate};
use tokio_postgres::NoTls;
use uuid::Uuid;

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

fn sandbox_host() -> String {
    std::env::var("AGENTGATE_TEST_HOST").unwrap_or_else(|_| "dind".into())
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
    target.join(format!("postgres-sandbox-{}-{nanos}", std::process::id()))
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
postgres_addr = "{addr}"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
"#
    );
    GatewayConfig::from_toml(&toml).expect("sandbox config must parse")
}

// Rebuild-from-row parsers: the store read-back must be EXACT — the hash
// chain re-hashes these records and any drift breaks verification.
fn level(text: &str) -> Level {
    match text {
        "LSafe" => Level::LSafe,
        "LReview" => Level::LReview,
        "LDanger" => Level::LDanger,
        other => panic!("unknown level {other}"),
    }
}

fn status(text: &str) -> CommandStatus {
    match text {
        "executed" => CommandStatus::Executed,
        "denied" => CommandStatus::Denied,
        "pending" => CommandStatus::Pending,
        "out_of_allowlist" => CommandStatus::OutOfAllowlist,
        other => panic!("unknown status {other}"),
    }
}

fn outcome(text: &str) -> DecisionOutcome {
    match text {
        "approved" => DecisionOutcome::Approved,
        "denied" => DecisionOutcome::Denied,
        "auto_grant" => DecisionOutcome::AutoGrant,
        "expired" => DecisionOutcome::Expired,
        other => panic!("unknown outcome {other}"),
    }
}

fn ts(row: &tokio_postgres::Row, idx: usize) -> SystemTime {
    SystemTime::from(row.get::<_, DateTime<Utc>>(idx))
}

const COMMAND_COLUMNS: &str = "SELECT id, ts, agent, target_host, level, family, command_raw, status, exit_code, decision_id, prev_hash, hash FROM commands ORDER BY ts ASC, id ASC";

/// Rebuild the command chain from raw rows by following the linkage: the
/// head is the row no other row points to, then each row is found by its
/// prev_hash. ts is the command's time, not insertion order — walking rows
/// in ts order would verify the wrong chain under out-of-order ts.
fn rebuild_chain(rows: &[tokio_postgres::Row]) -> Chain<CommandRecord> {
    let by_hash: HashMap<String, usize> = rows
        .iter()
        .enumerate()
        .map(|(i, r)| (r.get::<_, String>(11), i))
        .collect();
    let referenced: HashSet<String> = rows.iter().map(|r| r.get::<_, String>(10)).collect();
    let mut current = rows
        .iter()
        .enumerate()
        .find(|(_, r)| !referenced.contains(&r.get::<_, String>(11)))
        .map(|(i, _)| i)
        .expect("chain head must be unique");
    let mut entries: Vec<ChainEntry<CommandRecord>> = Vec::new();
    loop {
        let r = &rows[current];
        let prev_hash = r.get::<_, String>(10);
        let hash = r.get::<_, String>(11);
        entries.push(ChainEntry {
            record: CommandRecord {
                ts: ts(r, 1),
                agent: r.get(2),
                target_host: r.get(3),
                level: level(r.get(4)),
                family: r.get(5),
                command_raw: r.get(6),
                status: status(r.get(7)),
                exit_code: r.get(8),
                decision_id: r.get::<_, Option<Uuid>>(9).map(|id| id.to_string()),
            },
            prev_hash: prev_hash.clone(),
            hash: hash.clone(),
        });
        if prev_hash == GENESIS_HASH {
            break;
        }
        current = by_hash
            .get(&prev_hash)
            .copied()
            .expect("chain must not skip a row");
    }
    entries.reverse();
    assert_eq!(
        entries.len(),
        rows.len(),
        "every row must be in the chain — a fork leaves rows out"
    );
    Chain { entries }
}

#[tokio::test]
#[ignore = "sandbox test — run with --include-ignored (needs Docker)"]
async fn postgres_log_store_against_sandbox() {
    let dir = sandbox_dir();
    let (name, port) = sandbox_up(&dir);
    let _sandbox = Sandbox {
        dir: dir.clone(),
        name,
    };
    let addr = format!("{}:{port}", sandbox_host());
    migrate(&config(&addr)).await.expect("schema migrates");
    let store = build_log_store(&config(&addr)).expect("postgres log store");

    // fixed microsecond-aligned timestamps — deterministic chain order
    let t0 = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let at = |s: u64| t0 + Duration::from_secs(s);

    // 1. Three decisions appended through the port, read back RAW and
    //    verified with core's own Chain — proves the store chains exactly.
    let decisions = [
        DecisionRecord {
            ts: at(0),
            agent: "a1".into(),
            target_host: "host1".into(),
            family: "docker restart".into(),
            level: Level::LReview,
            outcome: DecisionOutcome::Approved,
            decided_by: "operatorA".into(),
            reason: None,
            grant_ttl: Some(Duration::from_secs(7200)),
        },
        DecisionRecord {
            ts: at(1),
            agent: "a2".into(),
            target_host: "host1".into(),
            family: "rm file".into(),
            level: Level::LDanger,
            outcome: DecisionOutcome::Denied,
            decided_by: "operatorA".into(),
            reason: Some("too risky".into()),
            grant_ttl: None,
        },
        DecisionRecord {
            ts: at(2),
            agent: "a1".into(),
            target_host: "host2".into(),
            family: "git pull".into(),
            level: Level::LSafe,
            outcome: DecisionOutcome::AutoGrant,
            decided_by: "auto_grant".into(),
            reason: None,
            grant_ttl: Some(Duration::from_secs(60)),
        },
    ];
    for d in &decisions {
        store.append_decision(d).await.expect("append_decision");
    }

    let (raw, conn) =
        tokio_postgres::connect(&format!("postgres://agentgate@{addr}/agentgate"), NoTls)
            .await
            .expect("raw connection");
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            eprintln!("raw connection closed: {e}");
        }
    });

    let rows = raw
        .query(
            "SELECT ts, agent, target_host, family, level, outcome, decided_by, reason, grant_ttl_seconds, prev_hash, hash FROM decisions ORDER BY ts ASC, id ASC",
            &[],
        )
        .await
        .expect("raw read decisions");
    assert_eq!(rows.len(), 3, "all three decisions must be in the table");
    let chain = Chain {
        entries: rows
            .iter()
            .map(|r| ChainEntry {
                record: DecisionRecord {
                    ts: ts(r, 0),
                    agent: r.get(1),
                    target_host: r.get(2),
                    family: r.get(3),
                    level: level(r.get(4)),
                    outcome: outcome(r.get(5)),
                    decided_by: r.get(6),
                    reason: r.get(7),
                    grant_ttl: r
                        .get::<_, Option<i32>>(8)
                        .map(|s| Duration::from_secs(s as u64)),
                },
                prev_hash: r.get(9),
                hash: r.get(10),
            })
            .collect(),
    };
    chain.verify().expect("decision chain must verify");
    assert_eq!(
        chain.entries[0].record.grant_ttl,
        Some(Duration::from_secs(7200)),
        "grant_ttl must round-trip as whole seconds"
    );

    let ids: Vec<Uuid> = raw
        .query("SELECT id FROM decisions ORDER BY ts ASC, id ASC", &[])
        .await
        .expect("read decision ids")
        .iter()
        .map(|r| r.get(0))
        .collect();

    // 2. Commands: two FK-linked to the decisions above, one LSafe auto
    //    (decision_id NULL). Chain verified from raw rows via core.
    let commands = [
        CommandRecord {
            ts: at(6),
            agent: "a1".into(),
            target_host: "host1".into(),
            level: Level::LReview,
            family: "docker restart".into(),
            command_raw: "docker restart api".into(),
            status: CommandStatus::Executed,
            exit_code: Some(0),
            decision_id: Some(ids[0].to_string()),
        },
        CommandRecord {
            ts: at(7),
            agent: "a2".into(),
            target_host: "host1".into(),
            level: Level::LDanger,
            family: "systemctl restart".into(),
            command_raw: "systemctl restart nginx".into(),
            status: CommandStatus::Denied,
            exit_code: None,
            decision_id: Some(ids[1].to_string()),
        },
        CommandRecord {
            ts: at(8),
            agent: "a1".into(),
            target_host: "host2".into(),
            level: Level::LSafe,
            family: "docker ps".into(),
            command_raw: "docker ps".into(),
            status: CommandStatus::Executed,
            exit_code: Some(0),
            decision_id: None,
        },
    ];
    for c in &commands {
        store.append_command(c).await.expect("append_command");
    }

    let cmd_rows = raw
        .query(COMMAND_COLUMNS, &[])
        .await
        .expect("raw read commands");
    assert_eq!(cmd_rows.len(), 3);
    let cmd_chain = rebuild_chain(&cmd_rows);
    cmd_chain.verify().expect("command chain must verify");
    assert_eq!(cmd_chain.entries[0].record.exit_code, Some(0));
    assert_eq!(cmd_chain.entries[1].record.exit_code, None);
    assert_eq!(
        cmd_chain.entries[0].record.decision_id,
        Some(ids[0].to_string())
    );
    assert_eq!(cmd_chain.entries[2].record.decision_id, None);

    // 3. Corruption: a raw UPDATE of one row's content must break core's
    //    verify at that exact position. The sandbox is throwaway — the chain
    //    stays broken from here on, by design.
    let tampered_id: Uuid = cmd_rows[1].get(0);
    let affected = raw
        .execute(
            "UPDATE commands SET command_raw = 'tampered' WHERE id = $1",
            &[&tampered_id],
        )
        .await
        .expect("tamper UPDATE");
    assert_eq!(affected, 1);
    let broken_rows = raw
        .query(COMMAND_COLUMNS, &[])
        .await
        .expect("re-read after tamper");
    let err = rebuild_chain(&broken_rows)
        .verify()
        .expect_err("tampered row must break the chain");
    assert_eq!(err, ChainError::ModifiedRow { position: 1 }, "{err}");

    // 4. FK proof: a well-formed uuid with no decision behind it must be refused.
    let ghost = Uuid::new_v4();
    let err = store
        .append_command(&CommandRecord {
            ts: at(9),
            agent: "a1".into(),
            target_host: "host1".into(),
            level: Level::LReview,
            family: "docker restart".into(),
            command_raw: "docker restart ghost".into(),
            status: CommandStatus::Pending,
            exit_code: None,
            decision_id: Some(ghost.to_string()),
        })
        .await
        .expect_err("FK violation must surface as an error");
    assert!(matches!(err, CoreError::LogStore(_)), "{err}");

    // 5. Search filters on the appended rows: agent, level, substring, time bounds.
    let by_agent = store
        .search(&LogFilter {
            agent: Some("a1".into()),
            ..Default::default()
        })
        .await
        .expect("search by agent");
    assert_eq!(by_agent.len(), 2, "a1 owns c1 and c3");
    assert_eq!(by_agent[0].decision_id, Some(ids[0].to_string()));

    let by_host = store
        .search(&LogFilter {
            target_host: Some("host1".into()),
            ..Default::default()
        })
        .await
        .expect("search by host");
    assert_eq!(by_host.len(), 2, "host1 owns c1 and c2");

    let by_host_host2 = store
        .search(&LogFilter {
            target_host: Some("host2".into()),
            ..Default::default()
        })
        .await
        .expect("search by host");
    assert_eq!(by_host_host2.len(), 1);
    assert_eq!(by_host_host2[0].agent, "a1");

    let by_level = store
        .search(&LogFilter {
            level: Some(Level::LDanger),
            ..Default::default()
        })
        .await
        .expect("search by level");
    assert_eq!(by_level.len(), 1);
    assert_eq!(by_level[0].agent, "a2");

    let by_pattern = store
        .search(&LogFilter {
            pattern: Some("docker".into()),
            ..Default::default()
        })
        .await
        .expect("search by pattern");
    assert_eq!(by_pattern.len(), 2, "two docker commands survive");

    let none_after = store
        .search(&LogFilter {
            from: Some(at(9)),
            ..Default::default()
        })
        .await
        .expect("search above last row");
    assert!(none_after.is_empty(), "from past the last row → 0 rows");

    let all_before = store
        .search(&LogFilter {
            to: Some(at(9)),
            ..Default::default()
        })
        .await
        .expect("search covering all rows");
    assert_eq!(all_before.len(), 3, "to past the last row → all rows");
}

#[tokio::test]
#[ignore = "sandbox test — run with --include-ignored (needs Docker)"]
async fn concurrent_appends_keep_a_single_valid_chain() {
    let dir = sandbox_dir();
    let (name, port) = sandbox_up(&dir);
    let _sandbox = Sandbox {
        dir: dir.clone(),
        name,
    };
    let addr = format!("{}:{port}", sandbox_host());
    migrate(&config(&addr)).await.expect("schema migrates");
    // Shared across the spawned writers — the lock serializes them.
    let store: std::sync::Arc<dyn application::ports::LogStore> =
        std::sync::Arc::from(build_log_store(&config(&addr)).expect("postgres log store"));

    // Scrambled timestamps: insertion order must not be inferred from ts —
    // the chain is linkage-ordered, and a ts-ordered head-read would fork.
    let t0 = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let records: Vec<CommandRecord> = (0..8)
        .map(|i| CommandRecord {
            ts: t0 + Duration::from_secs(8 - i),
            agent: format!("c{i}"),
            target_host: "host1".into(),
            level: Level::LReview,
            family: "docker restart".into(),
            command_raw: format!("docker restart api {i}"),
            status: CommandStatus::Executed,
            exit_code: Some(0),
            decision_id: None,
        })
        .collect();

    let mut handles = Vec::new();
    for record in records {
        let store = store.clone();
        handles.push(tokio::spawn(
            async move { store.append_command(&record).await },
        ));
    }
    for handle in handles {
        handle
            .await
            .expect("append task")
            .expect("concurrent append");
    }

    let (raw, conn) =
        tokio_postgres::connect(&format!("postgres://agentgate@{addr}/agentgate"), NoTls)
            .await
            .expect("raw connection");
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            eprintln!("raw connection closed: {e}");
        }
    });

    let rows = raw
        .query(COMMAND_COLUMNS, &[])
        .await
        .expect("raw read after concurrent appends");
    assert_eq!(rows.len(), 8, "every concurrent row must land");

    let chain = rebuild_chain(&rows);
    chain
        .verify()
        .expect("concurrent appends must keep one valid chain");
    assert_eq!(chain.entries.len(), 8);
}

/// Reads the chained journal through the LogStore port (what the jobs
/// module consumes) — proves the real Postgres adapter serves a verifiable
/// chain, not just the raw rows.
#[tokio::test]
#[ignore = "sandbox test — run with --include-ignored (needs Docker)"]
async fn chain_read_through_the_port_matches_the_written_chain() {
    let dir = sandbox_dir();
    let (name, port) = sandbox_up(&dir);
    let _sandbox = Sandbox {
        dir: dir.clone(),
        name,
    };
    let addr = format!("{}:{port}", sandbox_host());
    migrate(&config(&addr)).await.expect("schema migrates");
    let store = build_log_store(&config(&addr)).expect("postgres log store");

    let t0 = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let at = |s: u64| t0 + Duration::from_secs(s);

    store
        .append_command(&CommandRecord {
            ts: at(0),
            agent: "a1".into(),
            target_host: "host1".into(),
            level: Level::LSafe,
            family: "docker restart".into(),
            command_raw: "docker restart api".into(),
            status: CommandStatus::Executed,
            exit_code: Some(0),
            decision_id: None,
        })
        .await
        .expect("append command");
    store
        .append_command(&CommandRecord {
            ts: at(1),
            agent: "a1".into(),
            target_host: "host1".into(),
            level: Level::LSafe,
            family: "docker restart".into(),
            command_raw: "docker restart worker".into(),
            status: CommandStatus::Executed,
            exit_code: Some(0),
            decision_id: None,
        })
        .await
        .expect("append command");
    store
        .append_decision(&DecisionRecord {
            ts: at(2),
            agent: "a1".into(),
            target_host: "host1".into(),
            family: "docker restart".into(),
            level: Level::LDanger,
            outcome: DecisionOutcome::Approved,
            decided_by: "operatorA".into(),
            reason: None,
            grant_ttl: Some(Duration::from_secs(3600)),
        })
        .await
        .expect("append decision");

    let commands = store.chain_commands().await.expect("chain_commands");
    let decisions = store.chain_decisions().await.expect("chain_decisions");

    assert_eq!(commands.len(), 2, "both commands must be in the chain");
    assert_eq!(decisions.len(), 1, "the decision must be in the chain");

    Chain {
        entries: commands.clone(),
    }
    .verify()
    .expect("commands chain read through the port must verify");
    Chain {
        entries: decisions.clone(),
    }
    .verify()
    .expect("decisions chain read through the port must verify");

    assert_eq!(commands[0].record.command_raw, "docker restart api");
    assert_eq!(commands[1].record.command_raw, "docker restart worker");
    assert_eq!(decisions[0].record.decided_by, "operatorA");
    assert_eq!(
        decisions[0].record.grant_ttl,
        Some(Duration::from_secs(3600))
    );
}

#[tokio::test]
#[ignore = "sandbox test — run with --include-ignored (needs Docker)"]
async fn out_of_order_ts_appends_read_back_in_linkage_order() {
    let dir = sandbox_dir();
    let (name, port) = sandbox_up(&dir);
    let _sandbox = Sandbox {
        dir: dir.clone(),
        name,
    };
    let addr = format!("{}:{port}", sandbox_host());
    migrate(&config(&addr)).await.expect("schema migrates");
    let store = build_log_store(&config(&addr)).expect("postgres log store");

    let t0 = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let at = |s: u64| t0 + Duration::from_secs(s);

    for s in [2, 1, 3] {
        store
            .append_command(&CommandRecord {
                ts: at(s),
                agent: "agent1".into(),
                target_host: "host1".into(),
                level: Level::LSafe,
                family: "docker restart".into(),
                command_raw: format!("docker restart api {s}"),
                status: CommandStatus::Executed,
                exit_code: Some(0),
                decision_id: None,
            })
            .await
            .expect("append command");
    }

    let entries = store.chain_commands().await.expect("chain_commands");
    assert_eq!(entries.len(), 3);
    assert_eq!(
        entries[0].record.ts,
        at(2),
        "first-appended record must lead"
    );
    assert_eq!(entries[1].record.ts, at(1));
    assert_eq!(entries[2].record.ts, at(3));
    Chain { entries }
        .verify()
        .expect("out-of-order ts chain must verify");
}

#[tokio::test]
#[ignore = "sandbox test — run with --include-ignored (needs Docker)"]
async fn history_page_merges_orders_and_paginates() {
    let dir = sandbox_dir();
    let (name, port) = sandbox_up(&dir);
    let _sandbox = Sandbox {
        dir: dir.clone(),
        name,
    };
    let addr = format!("{}:{port}", sandbox_host());
    migrate(&config(&addr)).await.expect("schema migrates");
    let store = build_log_store(&config(&addr)).expect("postgres log store");

    let t0 = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let at = |s: u64| t0 + Duration::from_secs(s);

    store
        .append_command(&CommandRecord {
            ts: at(0),
            agent: "agent1".into(),
            target_host: "host1".into(),
            level: Level::LSafe,
            family: "ls".into(),
            command_raw: "ls /etc".into(),
            status: CommandStatus::Executed,
            exit_code: Some(0),
            decision_id: None,
        })
        .await
        .expect("append command at 0");
    store
        .append_decision(&DecisionRecord {
            ts: at(0),
            agent: "agent1".into(),
            target_host: "host1".into(),
            family: "docker restart".into(),
            level: Level::LDanger,
            outcome: DecisionOutcome::Approved,
            decided_by: "operator".into(),
            reason: Some("tie".into()),
            grant_ttl: Some(Duration::from_secs(300)),
        })
        .await
        .expect("append decision at 0");
    store
        .append_command(&CommandRecord {
            ts: at(2),
            agent: "agent1".into(),
            target_host: "host1".into(),
            level: Level::LDanger,
            family: "docker restart".into(),
            command_raw: "docker restart nginx".into(),
            status: CommandStatus::Executed,
            exit_code: Some(0),
            decision_id: None,
        })
        .await
        .expect("append command at 2");
    store
        .append_decision(&DecisionRecord {
            ts: at(4),
            agent: "agent2".into(),
            target_host: "host2".into(),
            family: "rm file".into(),
            level: Level::LDanger,
            outcome: DecisionOutcome::Denied,
            decided_by: "operator".into(),
            reason: Some("no".into()),
            grant_ttl: None,
        })
        .await
        .expect("append decision at 4");

    let summarize = |page: &HistoryPage| -> Vec<(&'static str, u64)> {
        page.rows
            .iter()
            .map(|row| match row {
                HistoryRow::Command(r) => (
                    "command",
                    r.ts.duration_since(t0).expect("after t0").as_secs(),
                ),
                HistoryRow::Decision(r) => (
                    "decision",
                    r.ts.duration_since(t0).expect("after t0").as_secs(),
                ),
            })
            .collect()
    };

    // full page: newest first, command leads decision on the equal-ts pair
    let page = store
        .history_page(&LogFilter::default(), 50, 0)
        .await
        .expect("history_page");
    assert_eq!(page.total, 4);
    assert_eq!(
        summarize(&page),
        vec![
            ("decision", 4),
            ("command", 2),
            ("command", 0),
            ("decision", 0)
        ]
    );
    match &page.rows[0] {
        HistoryRow::Decision(r) => {
            assert_eq!(r.outcome, DecisionOutcome::Denied);
            assert_eq!(r.reason.as_deref(), Some("no"));
        }
        other => panic!("expected decision, got {other:?}"),
    }
    match &page.rows[1] {
        HistoryRow::Command(r) => {
            assert_eq!(r.command_raw, "docker restart nginx");
            assert_eq!(r.exit_code, Some(0));
        }
        other => panic!("expected command, got {other:?}"),
    }

    // middle page: offset skips the newest row, total stays full
    let page = store
        .history_page(&LogFilter::default(), 2, 1)
        .await
        .expect("history_page");
    assert_eq!(page.total, 4);
    assert_eq!(summarize(&page), vec![("command", 2), ("command", 0)]);

    // offset past the end: empty page, full total
    let page = store
        .history_page(&LogFilter::default(), 2, 10)
        .await
        .expect("history_page");
    assert_eq!(page.total, 4);
    assert!(page.rows.is_empty(), "{:?}", summarize(&page));

    // filters apply to the merged union; pattern matches commands only
    let page = store
        .history_page(
            &LogFilter {
                agent: Some("agent2".into()),
                ..Default::default()
            },
            50,
            0,
        )
        .await
        .expect("history_page filtered by agent");
    assert_eq!(page.total, 1);
    assert_eq!(summarize(&page), vec![("decision", 4)]);

    let page = store
        .history_page(
            &LogFilter {
                pattern: Some("docker".into()),
                ..Default::default()
            },
            50,
            0,
        )
        .await
        .expect("history_page filtered by pattern");
    assert_eq!(page.total, 1);
    assert_eq!(summarize(&page), vec![("command", 2)]);

    let page = store
        .history_page(
            &LogFilter {
                from: Some(at(1)),
                to: Some(at(3)),
                ..Default::default()
            },
            50,
            0,
        )
        .await
        .expect("history_page filtered by time range");
    assert_eq!(page.total, 1);
    assert_eq!(summarize(&page), vec![("command", 2)]);
}
