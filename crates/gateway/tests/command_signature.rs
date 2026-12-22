mod harness;
use axum::http::StatusCode;
use fixtures::{keypair, sign};
use harness::command::{
    config_for, config_with_agents, harness, post, request_body, request_body_with_ts,
};
use harness::current_ts;

#[tokio::test]
async fn bad_signature_refuses_without_journaling() {
    let pair = keypair();
    let other = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["df"]);
    let harness = harness(config);
    let body = request_body("df -h", "host1", "agent");
    // signed by a key the gateway never registered
    let sig = sign(&other.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 6);
    assert_eq!(json["raison"], "unknown key or invalid signature");
    assert!(
        harness.logs.commands().is_empty(),
        "no truthful agent identity — nothing journaled"
    );
    assert!(harness.logs.decisions().is_empty());
}

#[tokio::test]
async fn missing_signature_refuses_without_journaling() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["df"]);
    let harness = harness(config);
    let body = request_body("df -h", "host1", "agent");

    let (status, json) = post(&harness, &body, None).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 6);
    assert!(harness.logs.commands().is_empty());
}

#[tokio::test]
async fn malformed_body_with_valid_signature_is_400() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["df"]);
    let harness = harness(config);
    let body = r#"{"command":"df -h"}"#; // missing host and user
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, body, Some(&sig)).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["raison"], "malformed request body");
    assert!(harness.logs.commands().is_empty());
}

#[tokio::test]
async fn malformed_body_with_bad_signature_is_6_not_400() {
    let pair = keypair();
    let other = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["df"]);
    let harness = harness(config);
    let body = "not json";
    let sig = sign(&other.key, body.as_bytes());

    let (status, json) = post(&harness, body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 6);
    assert!(harness.logs.commands().is_empty());
}

#[tokio::test]
async fn signature_attributes_journal_to_the_signing_agent_not_the_first() {
    let harness_a = keypair();
    let harness_b = keypair();
    let config =
        config_with_agents(&[("agent1", &harness_a.public), ("agent2", &harness_b.public)]);
    let harness = harness(config);
    let body = request_body("df -h", "host1", "agent");
    // signed by the second registered agent — identity comes from the key, not order
    let sig = sign(&harness_b.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "executed");

    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].agent, "agent2");
}

#[tokio::test]
async fn revoked_key_removed_from_config_is_refused_end_to_end() {
    let harness_a = keypair();
    let harness_b = keypair();
    // both were registered; agent2's key has been removed from the matrix
    let config = config_with_agents(&[("agent1", &harness_a.public)]);
    let harness = harness(config);
    let body = request_body("df -h", "host1", "agent");

    let sig = sign(&harness_b.key, body.as_bytes());
    let (status, json) = post(&harness, &body, Some(&sig)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 6);

    // the remaining agent is untouched by the revocation
    let sig = sign(&harness_a.key, body.as_bytes());
    let (status, json) = post(&harness, &body, Some(&sig)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "executed");
    assert_eq!(json["code_retour"], 0);

    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].agent, "agent1");
}

#[tokio::test]
async fn stale_timestamp_is_refused() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["df"]);
    let harness = harness(config);
    let body = request_body_with_ts("df -h", "host1", "agent", current_ts() - 600);
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 6);
    assert!(harness.logs.commands().is_empty(), "nothing executed");
}

#[tokio::test]
async fn missing_timestamp_is_refused() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["df"]);
    let harness = harness(config);
    let body = r#"{"command":"df -h","host":"host1","user":"agent"}"#.to_string();
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 6);
}
