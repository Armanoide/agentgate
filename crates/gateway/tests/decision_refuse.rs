mod harness;
use application::ports::ApprovalStore;
use axum::http::StatusCode;
use domain::model::{ApprovalRequest, Level};
use domain::request::REQUEST_TTL;
use fixtures::{keypair, sign_ns};
use gateway::auth::{AUTH_NAMESPACE, DECISION_NAMESPACE, STATUS_NAMESPACE};
use harness::current_ts;
use harness::decision::{
    config_for, decision_body, harness_with_clock, open_request, post_decision, post_json,
};
use memory::MemoryClock;
use std::sync::Arc;

#[tokio::test]
async fn unknown_id_resolves_to_nothing_and_is_refused() {
    let pair = keypair();
    let harness = harness_with_clock(
        config_for("agent1", &pair.public, true),
        Arc::new(MemoryClock::default()),
    );
    let body = decision_body("dead-beef", "approve", "operatorA", None);
    let sig = sign_ns(&pair.key, body.as_bytes(), DECISION_NAMESPACE);

    let (status, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 6);
    assert_eq!(json["raison"], "unknown request id — no open request");
    assert!(harness.logs.decisions().is_empty(), "nothing journaled");
}

#[tokio::test]
async fn unpinned_host_is_refused_before_any_grant() {
    let pair = keypair();
    // host1 allowed but never pinned — /api/command opens the ask with an
    // empty host_key, the decision must refuse at the pin check, fail-closed
    let harness = harness_with_clock(
        config_for("agent1", &pair.public, false),
        Arc::new(MemoryClock::default()),
    );
    let id = open_request(&harness, &pair).await;

    let body = decision_body(&id, "approve", "operatorA", None);
    let sig = sign_ns(&pair.key, body.as_bytes(), DECISION_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(json["statut"], "refused");
    assert_eq!(json["raison"], "host host1 not pinned in config — refusing");
    assert!(harness
        .grants
        .check("agent1", "docker restart", "host1")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn signature_refusals_wrong_namespace_wrong_key_stale_ts() {
    let pair = keypair();
    let harness = harness_with_clock(
        config_for("agent1", &pair.public, true),
        Arc::new(MemoryClock::default()),
    );
    let id = open_request(&harness, &pair).await;

    // wrong namespace — a /api/command or /api/status capture must not decide
    let body = decision_body(&id, "approve", "operatorA", None);
    let auth_sig = sign_ns(&pair.key, body.as_bytes(), AUTH_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&auth_sig)).await;
    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 6);
    let status_sig = sign_ns(&pair.key, body.as_bytes(), STATUS_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&status_sig)).await;
    assert_eq!(json["statut"], "refused");

    // wrong key — an unregistered signer cannot decide
    let other = keypair();
    let other_sig = sign_ns(&other.key, body.as_bytes(), DECISION_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&other_sig)).await;
    assert_eq!(json["statut"], "refused");

    // stale ts — outside the freshness window
    let stale = format!(
        "{{\"id\":\"{id}\",\"decision\":\"approve\",\"decided_by\":\"operatorA\",\"ts\":{}}}",
        current_ts() - 600
    );
    let stale_sig = sign_ns(&pair.key, stale.as_bytes(), DECISION_NAMESPACE);
    let (_, json) = post_decision(&harness, &stale, Some(&stale_sig)).await;
    assert_eq!(json["statut"], "refused");
    assert_eq!(json["raison"], "stale timestamp");

    // nothing was decided, the ask stays open
    assert!(harness.requests.mapping_get(&id).await.unwrap().is_some());
    assert!(harness.logs.decisions().is_empty());
}

#[tokio::test]
async fn malformed_body_with_valid_signature_is_refused_six() {
    let pair = keypair();
    let harness = harness_with_clock(
        config_for("agent1", &pair.public, true),
        Arc::new(MemoryClock::default()),
    );
    let body = r#"{"id":"a7f2-9c3d"}"#; // missing decision/decided_by/ts
    let sig = sign_ns(&pair.key, body.as_bytes(), DECISION_NAMESPACE);

    let (status, json) = post_decision(&harness, body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 6);
}

#[tokio::test]
async fn unknown_decision_value_fails_closed() {
    let pair = keypair();
    let harness = harness_with_clock(
        config_for("agent1", &pair.public, true),
        Arc::new(MemoryClock::default()),
    );
    let id = open_request(&harness, &pair).await;

    let body = decision_body(&id, "maybe", "operatorA", None);
    let sig = sign_ns(&pair.key, body.as_bytes(), DECISION_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 6);
    assert!(harness.requests.mapping_get(&id).await.unwrap().is_some());
}

/// The answered id resolves to the scope but the open request carries a
/// different id (a lingering mapping after a re-open) — refuse, decide nothing.
#[tokio::test]
async fn id_mismatch_when_the_open_request_has_another_id_is_refused() {
    let pair = keypair();
    let harness = harness_with_clock(
        config_for("agent1", &pair.public, true),
        Arc::new(MemoryClock::default()),
    );
    harness
        .requests
        .create(
            &ApprovalRequest {
                id: Some("aaaa-1111".into()),
                agent: "agent1".into(),
                target_host: "host1".into(),
                family: "docker restart".into(),
                level: Level::LDanger,
                command_raw: "docker restart nginx".into(),
                host_key: "ssh-ed25519 AAAA_PINNED host1".into(),
                created_at: None,
            },
            REQUEST_TTL,
        )
        .await
        .expect("create");
    harness
        .requests
        .mapping_create("aaaa-1111", "agent1", "docker restart", "host1")
        .await
        .expect("map real id");
    harness
        .requests
        .mapping_create("ffff-0000", "agent1", "docker restart", "host1")
        .await
        .expect("map lingering id");

    let body = decision_body("ffff-0000", "approve", "operatorA", None);
    let sig = sign_ns(&pair.key, body.as_bytes(), DECISION_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(json["statut"], "refused");
    assert_eq!(json["raison"], "request id no longer open — resubmit");
    assert_eq!(json["code_retour"], 6);
    assert!(
        harness
            .grants
            .check("agent1", "docker restart", "host1")
            .await
            .unwrap()
            .is_none(),
        "no grant for an id that is not the open request's"
    );
    // the real request survives — a stale id decided nothing
    assert_eq!(
        harness
            .requests
            .mapping_get("aaaa-1111")
            .await
            .unwrap()
            .map(|s| s.0),
        Some("agent1".into()),
        "the open request's real id still resolves"
    );
}

#[tokio::test]
async fn missing_operator_token_header_is_refused() {
    let pair = keypair();
    let harness = harness_with_clock(
        config_for("agent1", &pair.public, true),
        Arc::new(MemoryClock::default()),
    );
    let id = open_request(&harness, &pair).await;

    let body = decision_body(&id, "approve", "operatorA", None);
    let sig = sign_ns(&pair.key, body.as_bytes(), DECISION_NAMESPACE);
    let (_, json) = post_json(&harness, "/api/decision", &body, Some(&sig), None).await;

    assert_eq!(json["statut"], "refused");
    assert_eq!(json["raison"], "operator token required");
    assert_eq!(json["code_retour"], 6);
    assert!(harness.logs.decisions().is_empty(), "nothing journaled");
    assert!(harness.requests.mapping_get(&id).await.unwrap().is_some());
}

#[tokio::test]
async fn wrong_operator_token_is_refused() {
    let pair = keypair();
    let harness = harness_with_clock(
        config_for("agent1", &pair.public, true),
        Arc::new(MemoryClock::default()),
    );
    let id = open_request(&harness, &pair).await;

    let body = decision_body(&id, "approve", "operatorA", None);
    let sig = sign_ns(&pair.key, body.as_bytes(), DECISION_NAMESPACE);
    let (_, json) = post_json(
        &harness,
        "/api/decision",
        &body,
        Some(&sig),
        Some("wrong-token"),
    )
    .await;

    assert_eq!(json["statut"], "refused");
    assert_eq!(json["raison"], "operator token refused");
    assert_eq!(json["code_retour"], 6);
    assert!(harness.logs.decisions().is_empty(), "nothing journaled");
    assert!(harness.requests.mapping_get(&id).await.unwrap().is_some());
}

#[tokio::test]
async fn missing_operator_token_file_is_refused_fail_closed() {
    let pair = keypair();
    let mut harness = harness_with_clock(
        config_for("agent1", &pair.public, true),
        Arc::new(MemoryClock::default()),
    );
    harness.state.config.operator_token_file = None;
    let id = open_request(&harness, &pair).await;

    let body = decision_body(&id, "approve", "operatorA", None);
    let sig = sign_ns(&pair.key, body.as_bytes(), DECISION_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(json["statut"], "refused");
    assert_eq!(json["raison"], "operator authentication not configured");
    assert_eq!(json["code_retour"], 6);
    assert!(harness.logs.decisions().is_empty(), "nothing journaled");
    assert!(harness.requests.mapping_get(&id).await.unwrap().is_some());
}
