mod harness;
use domain::model::{
    CommandRecord, CommandStatus, DecisionOutcome, DecisionRecord, HistoryPage, HistoryRow, Level,
    LogFilter,
};
use harness::logs::{config, sandbox_dir, sandbox_host, sandbox_up, Sandbox};
use std::time::{Duration, UNIX_EPOCH};
use stores::{build_log_store, migrate};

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
