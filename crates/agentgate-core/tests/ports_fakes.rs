//! One test per port trait, run against its in-memory fake.

use agentgate_core::model::{
    ApprovalRequest, Command, CommandRecord, CommandStatus, DecisionOutcome, DecisionRecord, Grant,
    Level, LogFilter, SignatureRequest,
};
use agentgate_core::ports::{
    ApprovalStore, CredsProvider, GrantStore, LogStore, SignerClient, TargetExecutor,
};
use agentgate_fakes::{
    FakeApprovalStore, FakeCredsProvider, FakeGrantStore, FakeLogStore, FakeSignerClient,
    FakeTargetExecutor,
};
use std::time::{Duration, SystemTime};

#[tokio::test]
async fn fake_creds_provider_returns_throwaway_creds() {
    let provider = FakeCredsProvider;
    let (creds, ttl) = provider.get_ssh_creds("node1", "agent").await.unwrap();
    assert_eq!(creds.username, "agent");
    assert!(creds.certificate_pem.is_some());
    assert_eq!(ttl, Duration::from_secs(600));
}

#[tokio::test]
async fn fake_grant_store_put_then_check_returns_remaining_ttl() {
    let store = FakeGrantStore::default();
    let grant = Grant {
        agent: "opencode".into(),
        family: "docker restart".into(),
        target_host: "node1".into(),
    };

    assert!(store
        .check("opencode", "docker restart", "node1")
        .await
        .unwrap()
        .is_none());

    store.put(&grant, Duration::from_secs(7200)).await.unwrap();
    let remaining = store
        .check("opencode", "docker restart", "node1")
        .await
        .unwrap();
    assert!(remaining.is_some_and(|t| t > Duration::from_secs(7100)));

    // Other scopes are not covered.
    assert!(store
        .check("hermes", "docker restart", "node1")
        .await
        .unwrap()
        .is_none());
    assert!(store
        .check("opencode", "systemctl restart", "node1")
        .await
        .unwrap()
        .is_none());
    assert!(store
        .check("opencode", "docker restart", "node2")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn fake_log_store_appends_and_searches() {
    let store = FakeLogStore::default();
    let record = CommandRecord {
        ts: SystemTime::now(),
        agent: "opencode".into(),
        target_host: "node1".into(),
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
            agent: "opencode".into(),
            target_host: "node1".into(),
            family: "docker restart".into(),
            level: Level::L3,
            outcome: DecisionOutcome::Approved,
            decided_by: "norbert".into(),
            reason: None,
            grant_ttl: Some(Duration::from_secs(7200)),
        })
        .await
        .unwrap();

    let hits = store
        .search(&LogFilter {
            agent: Some("opencode".into()),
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
            agent: Some("hermes".into()),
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
            agent: "opencode".into(),
            family: "docker restart".into(),
            target_host: "node1".into(),
            host_key: "ssh-ed25519 AAAA_TEST node1".into(),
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
                agent: "opencode".into(),
                target_host: "node1".into(),
                user: "agent".into(),
                raw: "df -h".into(),
            },
            &agentgate_core::model::SshCreds {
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
        agent: "opencode".into(),
        family: "docker restart".into(),
        target_host: "node1".into(),
    };

    store.put(&grant, Duration::from_secs(7200)).await.unwrap();
    store.put(&grant, Duration::from_millis(100)).await.unwrap();

    // The 2 h TTL is gone: the scope expires on the short one.
    // std::thread::sleep — core's dev-deps do not enable tokio's "time" feature.
    std::thread::sleep(Duration::from_millis(150));
    assert!(store
        .check("opencode", "docker restart", "node1")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn fake_grant_store_expires_after_ttl() {
    let store = FakeGrantStore::default();
    let grant = Grant {
        agent: "hermes".into(),
        family: "systemctl restart".into(),
        target_host: "node2".into(),
    };

    store.put(&grant, Duration::from_millis(100)).await.unwrap();
    assert!(store
        .check("hermes", "systemctl restart", "node2")
        .await
        .unwrap()
        .is_some());

    std::thread::sleep(Duration::from_millis(150));
    assert!(store
        .check("hermes", "systemctl restart", "node2")
        .await
        .unwrap()
        .is_none());
}

fn approval_request(family: &str) -> ApprovalRequest {
    ApprovalRequest {
        agent: "opencode".into(),
        target_host: "node1".into(),
        family: family.into(),
        level: Level::L3,
        command_raw: format!("{family} nginx"),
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
    assert!(store.requests().is_empty(), "expired request is gone");
    // the scope may be re-created once the first one lapses
    assert!(store
        .create(&request, Duration::from_secs(300))
        .await
        .unwrap());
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
        logged("opencode", "node1", Level::L1, "df", "df -h", 0),
        logged(
            "opencode",
            "node2",
            Level::L3,
            "docker restart",
            "docker restart nginx",
            60,
        ),
        logged(
            "hermes",
            "node1",
            Level::L2,
            "cat",
            "cat /etc/app/.env",
            120,
        ),
        logged(
            "hermes",
            "node2",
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
                agent: Some("hermes".into()),
                ..Default::default()
            },
            vec!["cat /etc/app/.env", "systemctl restart nginx"],
        ),
        (
            "target_host",
            LogFilter {
                target_host: Some("node1".into()),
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
                agent: Some("opencode".into()),
                level: Some(Level::L3),
                ..Default::default()
            },
            vec!["docker restart nginx"],
        ),
        (
            "agent + target_host",
            LogFilter {
                agent: Some("hermes".into()),
                target_host: Some("node1".into()),
                ..Default::default()
            },
            vec!["cat /etc/app/.env"],
        ),
        (
            "target_host + pattern",
            LogFilter {
                target_host: Some("node2".into()),
                pattern: Some("systemctl".into()),
                ..Default::default()
            },
            vec!["systemctl restart nginx"],
        ),
        (
            "every filter at once",
            LogFilter {
                agent: Some("opencode".into()),
                target_host: Some("node1".into()),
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
