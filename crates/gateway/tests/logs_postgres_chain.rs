mod harness;
use domain::hash_chain::Chain;
use domain::model::{CommandRecord, CommandStatus, DecisionOutcome, DecisionRecord, Level};
use harness::logs::{
    config, rebuild_chain, sandbox_dir, sandbox_host, sandbox_up, Sandbox, COMMAND_COLUMNS,
};
use std::time::{Duration, UNIX_EPOCH};
use stores::{build_log_store, migrate};
use tokio_postgres::NoTls;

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
