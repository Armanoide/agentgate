mod harness;
use domain::error::CoreError;
use domain::hash_chain::{Chain, ChainEntry, ChainError};
use domain::model::{
    CommandRecord, CommandStatus, DecisionOutcome, DecisionRecord, Level, LogFilter,
};
use harness::logs::{
    config, level, outcome, rebuild_chain, sandbox_dir, sandbox_host, sandbox_up, ts, Sandbox,
    COMMAND_COLUMNS,
};
use std::time::{Duration, UNIX_EPOCH};
use stores::{build_log_store, migrate};
use tokio_postgres::NoTls;
use uuid::Uuid;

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
