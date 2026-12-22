use application::ports::LogStore;
use domain::model::{
    CommandRecord, CommandStatus, DecisionOutcome, DecisionRecord, Level, LogFilter,
};
use memory::MemoryLogStore;
use std::time::{Duration, SystemTime};

#[tokio::test]
async fn memory_log_store_appends_and_searches() {
    let store = MemoryLogStore::default();
    let record = CommandRecord {
        ts: SystemTime::now(),
        agent: "agent1".into(),
        target_host: "host1".into(),
        level: Level::LDanger,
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
            agent: "agent1".into(),
            target_host: "host1".into(),
            family: "docker restart".into(),
            level: Level::LDanger,
            outcome: DecisionOutcome::Approved,
            decided_by: "operatorA".into(),
            reason: None,
            grant_ttl: Some(Duration::from_secs(7200)),
        })
        .await
        .unwrap();

    let hits = store
        .search(&LogFilter {
            agent: Some("agent1".into()),
            level: Some(Level::LDanger),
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
            agent: Some("agent2".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(misses.is_empty());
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
async fn journal() -> MemoryLogStore {
    let store = MemoryLogStore::default();
    let rows = [
        logged("agent1", "host1", Level::LSafe, "df", "df -h", 0),
        logged(
            "agent1",
            "host2",
            Level::LDanger,
            "docker restart",
            "docker restart nginx",
            60,
        ),
        logged(
            "agent2",
            "host1",
            Level::LReview,
            "cat",
            "cat /etc/app/.env",
            120,
        ),
        logged(
            "agent2",
            "host2",
            Level::LDanger,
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
async fn memory_log_store_search_applies_each_filter_and_combinations() {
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
                agent: Some("agent2".into()),
                ..Default::default()
            },
            vec!["cat /etc/app/.env", "systemctl restart nginx"],
        ),
        (
            "target_host",
            LogFilter {
                target_host: Some("host1".into()),
                ..Default::default()
            },
            vec!["cat /etc/app/.env", "df -h"],
        ),
        (
            "level LSafe",
            LogFilter {
                level: Some(Level::LSafe),
                ..Default::default()
            },
            vec!["df -h"],
        ),
        (
            "level LDanger",
            LogFilter {
                level: Some(Level::LDanger),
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
                agent: Some("agent1".into()),
                level: Some(Level::LDanger),
                ..Default::default()
            },
            vec!["docker restart nginx"],
        ),
        (
            "agent + target_host",
            LogFilter {
                agent: Some("agent2".into()),
                target_host: Some("host1".into()),
                ..Default::default()
            },
            vec!["cat /etc/app/.env"],
        ),
        (
            "target_host + pattern",
            LogFilter {
                target_host: Some("host2".into()),
                pattern: Some("systemctl".into()),
                ..Default::default()
            },
            vec!["systemctl restart nginx"],
        ),
        (
            "every filter at once",
            LogFilter {
                agent: Some("agent1".into()),
                target_host: Some("host1".into()),
                level: Some(Level::LSafe),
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
