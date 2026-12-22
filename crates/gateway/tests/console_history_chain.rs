mod harness;
use application::ports::LogStore;
use axum::http::{Method, StatusCode};
use domain::model::{CommandRecord, CommandStatus, DecisionOutcome, DecisionRecord, Level};
use harness::console::{call, inject, login_cookie, queue_state};

#[tokio::test]
async fn history_returns_timeline_and_chain_ok() {
    let (state, _, _, logs) = queue_state();
    let cookie = login_cookie(&state).await;
    logs.append_command(&CommandRecord {
        ts: std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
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
    .expect("append command");
    logs.append_decision(&DecisionRecord {
        ts: std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_060),
        agent: "agent1".into(),
        target_host: "host1".into(),
        family: "docker restart".into(),
        level: Level::LDanger,
        outcome: DecisionOutcome::Approved,
        decided_by: "operator".into(),
        reason: Some("ok".into()),
        grant_ttl: Some(std::time::Duration::from_secs(300)),
    })
    .await
    .expect("append decision");

    let (status, json, _) = call(
        &state,
        Method::GET,
        "/api/console/history",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let rows = json["entries"].as_array().expect("array");
    assert_eq!(rows.len(), 2, "{json}");
    // newest first: the later decision leads, carrying its own fields
    assert_eq!(rows[0]["kind"], "decision", "{json}");
    assert_eq!(rows[0]["ts"], 1_700_000_060);
    assert_eq!(rows[0]["decided_by"], "operator");
    assert_eq!(rows[1]["kind"], "command", "{json}");
    assert_eq!(rows[1]["ts"], 1_700_000_000);
    assert_eq!(rows[1]["command_raw"], "ls /etc");
    assert_eq!(rows[1]["status"], "executed");
    assert_eq!(json["total"], 2, "{json}");
    assert_eq!(json["limit"], 50, "{json}");
    assert_eq!(json["offset"], 0, "{json}");

    let (status, json, _) = call(
        &state,
        Method::GET,
        "/api/console/chain-status",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["commands"]["status"], "ok", "{json}");
    assert_eq!(json["commands"]["count"], 1);
    assert_eq!(json["decisions"]["status"], "ok", "{json}");
    assert_eq!(json["decisions"]["count"], 1);
}

#[tokio::test]
async fn history_paginates_and_validates_params() {
    let (state, _, _, logs) = queue_state();
    let cookie = login_cookie(&state).await;
    let at = |s: u64| std::time::UNIX_EPOCH + std::time::Duration::from_secs(s);
    logs.append_command(&CommandRecord {
        ts: at(1_700_000_000),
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
    .expect("append command");
    logs.append_decision(&DecisionRecord {
        ts: at(1_700_000_030),
        agent: "agent1".into(),
        target_host: "host1".into(),
        family: "docker restart".into(),
        level: Level::LDanger,
        outcome: DecisionOutcome::Approved,
        decided_by: "operator".into(),
        reason: Some("ok".into()),
        grant_ttl: Some(std::time::Duration::from_secs(300)),
    })
    .await
    .expect("append decision");
    logs.append_command(&CommandRecord {
        ts: at(1_700_000_060),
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
    .expect("append command");

    let (status, json, _) = call(
        &state,
        Method::GET,
        "/api/console/history?limit=2&offset=1",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["total"], 3, "{json}");
    assert_eq!(json["limit"], 2, "{json}");
    assert_eq!(json["offset"], 1, "{json}");
    let rows = json["entries"].as_array().expect("array");
    assert_eq!(rows.len(), 2, "{json}");
    // newest first, page starts at the second entry
    assert_eq!(rows[0]["kind"], "decision", "{json}");
    assert_eq!(rows[0]["ts"], 1_700_000_030);
    assert_eq!(rows[1]["kind"], "command", "{json}");
    assert_eq!(rows[1]["ts"], 1_700_000_000);

    for (query, expected_error) in [
        ("limit=0", "limit must be a valid integer between 1 and 200"),
        (
            "limit=201",
            "limit must be a valid integer between 1 and 200",
        ),
        ("offset=abc", "offset must be a valid non-negative integer"),
    ] {
        let (status, json, _) = call(
            &state,
            Method::GET,
            &format!("/api/console/history?{query}"),
            None,
            Some(&cookie),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {json}");
        assert_eq!(json["error"], expected_error, "{query}: {json}");
    }
}

#[tokio::test]
async fn history_filters_by_agent_pattern_level_and_time() {
    let (state, _, _, logs) = queue_state();
    let cookie = login_cookie(&state).await;
    let at = |s: u64| std::time::UNIX_EPOCH + std::time::Duration::from_secs(s);
    logs.append_command(&CommandRecord {
        ts: at(1_700_000_000),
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
    .expect("append command");
    logs.append_decision(&DecisionRecord {
        ts: at(1_700_000_030),
        agent: "agent1".into(),
        target_host: "host1".into(),
        family: "docker restart".into(),
        level: Level::LDanger,
        outcome: DecisionOutcome::Approved,
        decided_by: "operator".into(),
        reason: Some("ok".into()),
        grant_ttl: Some(std::time::Duration::from_secs(300)),
    })
    .await
    .expect("append decision");
    logs.append_command(&CommandRecord {
        ts: at(1_700_000_060),
        agent: "agent2".into(),
        target_host: "host2".into(),
        level: Level::LDanger,
        family: "docker restart".into(),
        command_raw: "docker restart nginx".into(),
        status: CommandStatus::Executed,
        exit_code: Some(0),
        decision_id: None,
    })
    .await
    .expect("append command");

    let cases = [
        ("agent=agent1", 2u64, vec!["decision", "command"]),
        ("agent=agent2", 1, vec!["command"]),
        ("pattern=docker", 1, vec!["command"]),
        ("level=LDanger", 2, vec!["command", "decision"]),
        ("from=1700000050&to=1700000100", 1, vec!["command"]),
        ("from=1700000050", 1, vec!["command"]),
    ];
    for (query, expected_total, expected_kinds) in cases {
        let (status, json, _) = call(
            &state,
            Method::GET,
            &format!("/api/console/history?{query}"),
            None,
            Some(&cookie),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{query}: {json}");
        assert_eq!(json["total"], expected_total, "{query}: {json}");
        let kinds: Vec<&str> = json["entries"]
            .as_array()
            .expect("array")
            .iter()
            .map(|row| row["kind"].as_str().expect("kind"))
            .collect();
        assert_eq!(kinds, expected_kinds, "{query}: {json}");
    }

    for (query, expected_error) in [
        ("level=bad", "level must be LSafe, LReview or LDanger"),
        ("from=abc", "from must be a non-negative integer"),
        ("to=-1", "to must be a non-negative integer"),
        ("from=18446744073709551615", "from out of range"),
    ] {
        let (status, json, _) = call(
            &state,
            Method::GET,
            &format!("/api/console/history?{query}"),
            None,
            Some(&cookie),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {json}");
        assert_eq!(json["error"], expected_error, "{query}: {json}");
    }
}

#[tokio::test]
async fn chain_status_caches_and_invalidates_on_decide() {
    let (state, requests, _, logs) = queue_state();
    let cookie = login_cookie(&state).await;

    let (status, json, _) = call(
        &state,
        Method::GET,
        "/api/console/chain-status",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["commands"]["count"], 0, "{json}");

    // direct store write bypasses the gateway — the cache holds for its TTL
    logs.append_command(&CommandRecord {
        ts: std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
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
    .expect("append command");
    let (_, json, _) = call(
        &state,
        Method::GET,
        "/api/console/chain-status",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(json["commands"]["count"], 0, "still cached: {json}");

    // a gateway journal write invalidates the cache
    inject(&requests, "hhhh-8888", std::time::Duration::from_secs(300)).await;
    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/decide",
        Some(r#"{"id":"hhhh-8888","kind":"deny","reason":"no"}"#),
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["statut"], "denied", "{json}");

    let (_, json, _) = call(
        &state,
        Method::GET,
        "/api/console/chain-status",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(json["commands"]["count"], 1, "{json}");
    assert_eq!(json["decisions"]["count"], 1, "{json}");
    assert_eq!(json["commands"]["status"], "ok", "{json}");
    assert_eq!(json["decisions"]["status"], "ok", "{json}");
}
