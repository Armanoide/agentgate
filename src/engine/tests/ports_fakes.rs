//! One test per port trait, run against its in-memory fake.

use engine::model::{
    ApprovalRequest, Command, CommandRecord, CommandStatus, DecisionOutcome, DecisionRecord, Grant,
    Level, LogFilter, SignatureRequest,
};
use engine::ports::{
    ApprovalStore, CredsProvider, GrantStore, LogStore, SignerClient, TargetExecutor,
};
use fakes::{
    FakeApprovalStore, FakeCredsProvider, FakeGrantStore, FakeLogStore, FakeSignerClient,
    FakeTargetExecutor,
};
use std::time::{Duration, SystemTime};

#[tokio::test]
async fn fake_creds_provider_returns_throwaway_creds() {
    let provider = FakeCredsProvider;
    let (creds, ttl) = provider.get_ssh_creds("machineA", "agent").await.unwrap();
    assert_eq!(creds.username, "agent");
    assert!(creds.certificate_pem.is_some());
    assert_eq!(ttl, Duration::from_secs(600));
}

#[tokio::test]
async fn fake_grant_store_put_then_check_returns_remaining_ttl() {
    let store = FakeGrantStore::default();
    let grant = Grant {
        agent: "harnessA".into(),
        family: "docker restart".into(),
        target_host: "machineA".into(),
    };

    assert!(store
        .check("harnessA", "docker restart", "machineA")
        .await
        .unwrap()
        .is_none());

    store.put(&grant, Duration::from_secs(7200)).await.unwrap();
    let remaining = store
        .check("harnessA", "docker restart", "machineA")
        .await
        .unwrap();
    assert!(remaining.is_some_and(|t| t > Duration::from_secs(7100)));

    // Other scopes are not covered.
    assert!(store
        .check("harnessB", "docker restart", "machineA")
        .await
        .unwrap()
        .is_none());
    assert!(store
        .check("harnessA", "systemctl restart", "machineA")
        .await
        .unwrap()
        .is_none());
    assert!(store
        .check("harnessA", "docker restart", "machineB")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn fake_log_store_appends_and_searches() {
    let store = FakeLogStore::default();
    let record = CommandRecord {
        ts: SystemTime::now(),
        agent: "harnessA".into(),
        target_host: "machineA".into(),
        level: Level::L3,
        family: "docker restart".into(),
        command_raw: "docker restart nginx".into(),
        status: CommandStatus::Executed,
        exit_code: Some(0),
        decision_id: None,
    };
    store.append_command(&record).await.unwrap();
    store
        .append_decision(&DecisionRecord {
            ts: SystemTime::now(),
            agent: "harnessA".into(),
            target_host: "machineA".into(),
            family: "docker restart".into(),
            level: Level::L3,
            outcome: DecisionOutcome::Approved,
            decided_by: "operatorA".into(),
            reason: None,
            grant_ttl: Some(Duration::from_secs(7200)),
        })
        .await
        .unwrap();

    let hits = store
        .search(&LogFilter {
            agent: Some("harnessA".into()),
            level: Some(Level::L3),
            pattern: Some("nginx".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(store.commands().len(), 1);
    assert_eq!(store.decisions().len(), 1);

    let misses = store
        .search(&LogFilter {
            agent: Some("harnessB".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(misses.is_empty());
}

#[tokio::test]
async fn fake_signer_client_returns_signature() {
    let client = FakeSignerClient;
    let sig = client
        .sign(&SignatureRequest {
            agent: "harnessA".into(),
            family: "docker restart".into(),
            target_host: "machineA".into(),
            host_key: "ssh-ed25519 AAAA_TEST machineA".into(),
            command_raw: "docker restart nginx".into(),
        })
        .await
        .unwrap();
    assert_eq!(sig.len(), 64);
}

#[tokio::test]
async fn fake_target_executor_executes_without_ssh() {
    let executor = FakeTargetExecutor;
    let out = executor
        .execute(
            &Command {
                agent: "harnessA".into(),
                target_host: "machineA".into(),
                user: "agent".into(),
                raw: "df -h".into(),
            },
            &engine::model::SshCreds {
                username: "agent".into(),
                private_key_pem: String::new(),
                certificate_pem: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(out.exit_code, 0);
    assert!(out.stdout.contains("df -h"));
}

/// Re-put on the same scope replaces the TTL — including with a shorter one,
/// which is what proves the last write wins rather than the longest.
#[tokio::test]
async fn fake_grant_store_re_put_overrides_previous_ttl() {
    let store = FakeGrantStore::default();
    let grant = Grant {
        agent: "harnessA".into(),
        family: "docker restart".into(),
        target_host: "machineA".into(),
    };

    store.put(&grant, Duration::from_secs(7200)).await.unwrap();
    store.put(&grant, Duration::from_millis(100)).await.unwrap();

    // The 2 h TTL is gone: the scope expires on the short one.
    // std::thread::sleep — core's dev-deps do not enable tokio's "time" feature.
    std::thread::sleep(Duration::from_millis(150));
    assert!(store
        .check("harnessA", "docker restart", "machineA")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn fake_grant_store_expires_after_ttl() {
    let store = FakeGrantStore::default();
    let grant = Grant {
        agent: "harnessB".into(),
        family: "systemctl restart".into(),
        target_host: "machineB".into(),
    };

    store.put(&grant, Duration::from_millis(100)).await.unwrap();
    assert!(store
        .check("harnessB", "systemctl restart", "machineB")
        .await
        .unwrap()
        .is_some());

    std::thread::sleep(Duration::from_millis(150));
    assert!(store
        .check("harnessB", "systemctl restart", "machineB")
        .await
        .unwrap()
        .is_none());
}

fn approval_request(family: &str) -> ApprovalRequest {
    ApprovalRequest {
        id: None,
        agent: "harnessA".into(),
        target_host: "machineA".into(),
        family: family.into(),
        level: Level::L3,
        command_raw: format!("{family} nginx"),
        host_key: "".into(),
    }
}

#[tokio::test]
async fn fake_approval_store_rejects_duplicate_scope() {
    let store = FakeApprovalStore::default();
    let request = approval_request("docker restart");

    assert!(store
        .create(&request, Duration::from_secs(300))
        .await
        .unwrap());
    assert!(!store
        .create(&request, Duration::from_secs(300))
        .await
        .unwrap());
    // a different scope is not blocked
    let other = approval_request("systemctl restart");
    assert!(store
        .create(&other, Duration::from_secs(300))
        .await
        .unwrap());
    assert_eq!(store.requests().len(), 2);
}

#[tokio::test]
async fn fake_approval_store_expires_after_ttl() {
    let store = FakeApprovalStore::default();
    let request = approval_request("docker restart");

    assert!(store
        .create(&request, Duration::from_millis(100))
        .await
        .unwrap());
    // core's dev-deps do not enable tokio's "time" feature
    std::thread::sleep(Duration::from_millis(150));
    assert!(store.requests().is_empty(), "expired request is not live");
    // NX parity: the lapsed request still occupies the key (safety window),
    // so re-create refuses instead of overwriting it
    assert!(!store
        .create(&request, Duration::from_secs(300))
        .await
        .unwrap());
}

#[tokio::test]
async fn fake_approval_store_get_reports_expiry_without_pruning() {
    let clock = std::sync::Arc::new(fakes::FakeClock::default());
    let store = FakeApprovalStore::with_clock(clock.clone());
    let request = approval_request("docker restart");
    store
        .create(&request, Duration::from_secs(300))
        .await
        .unwrap();

    let (fetched, expired) = store
        .get("harnessA", "docker restart", "machineA")
        .await
        .unwrap()
        .expect("request must read back");
    assert_eq!(fetched.family, "docker restart");
    assert!(!expired, "fresh request is not expired");

    clock.advance(Duration::from_secs(301));
    let (fetched, expired) = store
        .get("harnessA", "docker restart", "machineA")
        .await
        .unwrap()
        .expect("request must read back");
    assert_eq!(fetched.family, "docker restart");
    assert!(expired, "the window has lapsed — the caller sees it");
    // the stale entry stays visible — read neither prunes nor deletes it
    assert_eq!(store.requests().len(), 0, "only live requests are listed");
}

#[tokio::test]
async fn fake_approval_store_requests_returns_only_live_ones() {
    let store = FakeApprovalStore::default();
    let live = approval_request("docker restart");
    store.create(&live, Duration::from_secs(300)).await.unwrap();
    let short = approval_request("systemctl restart");
    store
        .create(&short, Duration::from_millis(100))
        .await
        .unwrap();

    std::thread::sleep(Duration::from_millis(150));
    let requests = store.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].family, "docker restart");
}

#[tokio::test]
async fn fake_approval_store_mapping_resolves_and_closes() {
    let store = FakeApprovalStore::default();

    assert_eq!(store.mapping_get("a7f2-9c3d").await.unwrap(), None);
    assert!(
        store
            .mapping_create("a7f2-9c3d", "harnessA", "docker restart", "machineA")
            .await
            .unwrap(),
        "first insert must succeed"
    );
    assert!(
        !store
            .mapping_create("a7f2-9c3d", "harnessB", "cat", "machineB")
            .await
            .unwrap(),
        "a colliding id is refused, never overwritten"
    );
    assert_eq!(
        store.mapping_get("a7f2-9c3d").await.unwrap(),
        Some((
            "harnessA".into(),
            "docker restart".into(),
            "machineA".into()
        ))
    );

    store.mapping_delete("a7f2-9c3d").await.unwrap();
    assert_eq!(store.mapping_get("a7f2-9c3d").await.unwrap(), None);
    store.mapping_delete("a7f2-9c3d").await.unwrap();
    assert!(
        store.mapping_delete("ghost-id").await.is_ok(),
        "delete is idempotent"
    );
}

fn logged(
    agent: &str,
    target_host: &str,
    level: Level,
    family: &str,
    raw: &str,
    offset_secs: u64,
) -> CommandRecord {
    CommandRecord {
        ts: SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000 + offset_secs),
        agent: agent.into(),
        target_host: target_host.into(),
        level,
        family: family.into(),
        command_raw: raw.into(),
        status: CommandStatus::Executed,
        exit_code: Some(0),
        decision_id: None,
    }
}

fn matched_raws(records: &[CommandRecord]) -> Vec<String> {
    let mut raws: Vec<String> = records.iter().map(|r| r.command_raw.clone()).collect();
    raws.sort();
    raws
}

/// Journal fixture: four rows differing on every searchable field.
async fn journal() -> FakeLogStore {
    let store = FakeLogStore::default();
    let rows = [
        logged("harnessA", "machineA", Level::L1, "df", "df -h", 0),
        logged(
            "harnessA",
            "machineB",
            Level::L3,
            "docker restart",
            "docker restart nginx",
            60,
        ),
        logged(
            "harnessB",
            "machineA",
            Level::L2,
            "cat",
            "cat /etc/app/.env",
            120,
        ),
        logged(
            "harnessB",
            "machineB",
            Level::L3,
            "systemctl restart",
            "systemctl restart nginx",
            180,
        ),
    ];
    for row in rows {
        store.append_command(&row).await.unwrap();
    }
    store
}

#[tokio::test]
async fn fake_log_store_search_applies_each_filter_and_combinations() {
    let store = journal().await;
    let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let at = |secs: u64| base + Duration::from_secs(secs);

    let cases: Vec<(&str, LogFilter, Vec<&str>)> = vec![
        (
            "no filter returns everything",
            LogFilter::default(),
            vec![
                "cat /etc/app/.env",
                "df -h",
                "docker restart nginx",
                "systemctl restart nginx",
            ],
        ),
        (
            "agent",
            LogFilter {
                agent: Some("harnessB".into()),
                ..Default::default()
            },
            vec!["cat /etc/app/.env", "systemctl restart nginx"],
        ),
        (
            "target_host",
            LogFilter {
                target_host: Some("machineA".into()),
                ..Default::default()
            },
            vec!["cat /etc/app/.env", "df -h"],
        ),
        (
            "level L1",
            LogFilter {
                level: Some(Level::L1),
                ..Default::default()
            },
            vec!["df -h"],
        ),
        (
            "level L3",
            LogFilter {
                level: Some(Level::L3),
                ..Default::default()
            },
            vec!["docker restart nginx", "systemctl restart nginx"],
        ),
        (
            "pattern substring",
            LogFilter {
                pattern: Some("restart".into()),
                ..Default::default()
            },
            vec!["docker restart nginx", "systemctl restart nginx"],
        ),
        (
            "pattern on hidden file",
            LogFilter {
                pattern: Some(".env".into()),
                ..Default::default()
            },
            vec!["cat /etc/app/.env"],
        ),
        (
            "from is inclusive",
            LogFilter {
                from: Some(at(60)),
                ..Default::default()
            },
            vec![
                "cat /etc/app/.env",
                "docker restart nginx",
                "systemctl restart nginx",
            ],
        ),
        (
            "to is inclusive",
            LogFilter {
                to: Some(at(60)),
                ..Default::default()
            },
            vec!["df -h", "docker restart nginx"],
        ),
        (
            "from + to window",
            LogFilter {
                from: Some(at(60)),
                to: Some(at(120)),
                ..Default::default()
            },
            vec!["cat /etc/app/.env", "docker restart nginx"],
        ),
        (
            "agent + level",
            LogFilter {
                agent: Some("harnessA".into()),
                level: Some(Level::L3),
                ..Default::default()
            },
            vec!["docker restart nginx"],
        ),
        (
            "agent + target_host",
            LogFilter {
                agent: Some("harnessB".into()),
                target_host: Some("machineA".into()),
                ..Default::default()
            },
            vec!["cat /etc/app/.env"],
        ),
        (
            "target_host + pattern",
            LogFilter {
                target_host: Some("machineB".into()),
                pattern: Some("systemctl".into()),
                ..Default::default()
            },
            vec!["systemctl restart nginx"],
        ),
        (
            "every filter at once",
            LogFilter {
                agent: Some("harnessA".into()),
                target_host: Some("machineA".into()),
                level: Some(Level::L1),
                pattern: Some("df".into()),
                from: Some(at(0)),
                to: Some(at(60)),
            },
            vec!["df -h"],
        ),
        (
            "unknown agent matches nothing",
            LogFilter {
                agent: Some("ghost".into()),
                ..Default::default()
            },
            vec![],
        ),
        (
            "unknown pattern matches nothing",
            LogFilter {
                pattern: Some("reboot".into()),
                ..Default::default()
            },
            vec![],
        ),
        (
            "window past the journal matches nothing",
            LogFilter {
                from: Some(at(181)),
                ..Default::default()
            },
            vec![],
        ),
        (
            "empty window matches nothing",
            LogFilter {
                from: Some(at(120)),
                to: Some(at(60)),
                ..Default::default()
            },
            vec![],
        ),
    ];

    for (name, filter, expected) in cases {
        let hits = store.search(&filter).await.unwrap();
        assert_eq!(matched_raws(&hits), expected, "case: {name}");
    }
}
