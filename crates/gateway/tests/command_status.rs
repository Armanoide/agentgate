mod harness;
use application::ports::ApprovalStore;
use axum::http::StatusCode;
use domain::model::Grant;
use fixtures::{keypair, sign};
use gateway::auth::STATUS_NAMESPACE;
use harness::command::{config_for, harness, harness_with_clock, post, post_status, request_body};
use harness::sign_ns;
use memory::MemoryClock;
use std::sync::Arc;
use std::time::Duration;

#[tokio::test]
async fn status_granted_when_grant_present() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["cat"]);
    let harness = harness(config);
    harness
        .grants
        .put(
            &Grant {
                agent: "agent1".into(),
                family: "cat".into(),
                target_host: "host1".into(),
            },
            std::time::Duration::from_secs(3600),
        )
        .await
        .expect("grant");
    let body = request_body("cat /etc/passwd", "host1", "agent");
    let sig = sign_ns(&pair.key, body.as_bytes(), STATUS_NAMESPACE);

    let (status, json) = post_status(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "granted");
}

#[tokio::test]
async fn status_pending_when_request_open() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["cat"]);
    let harness = harness(config);
    let body = request_body("cat /etc/passwd", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());
    let status_sig = sign_ns(&pair.key, body.as_bytes(), STATUS_NAMESPACE);

    let (_, pending) = post(&harness, &body, Some(&sig)).await;
    assert_eq!(pending["statut"], "pending");

    let (status, json) = post_status(&harness, &body, Some(&status_sig)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "pending");
}

#[tokio::test]
async fn status_expired_when_request_window_lapsed() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["cat"]);
    let clock = Arc::new(MemoryClock::default());
    let harness = harness_with_clock(config, clock.clone());
    let body = request_body("cat /etc/passwd", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (_, pending) = post(&harness, &body, Some(&sig)).await;
    assert_eq!(pending["statut"], "pending");

    clock.advance(Duration::from_secs(301));
    let status_sig = sign_ns(&pair.key, body.as_bytes(), STATUS_NAMESPACE);
    let (status, json) = post_status(&harness, &body, Some(&status_sig)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "expired");
}

#[tokio::test]
async fn status_declined_when_nothing_open() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["cat"]);
    let harness = harness(config);
    let body = request_body("cat /etc/passwd", "host1", "agent");
    let sig = sign_ns(&pair.key, body.as_bytes(), STATUS_NAMESPACE);

    let (status, json) = post_status(&harness, &body, Some(&sig)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "declined");
}

#[tokio::test]
async fn status_declined_after_resolution_not_double_resolvable() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["cat"]);
    let clock = Arc::new(MemoryClock::default());
    let harness = harness_with_clock(config, clock.clone());
    let body = request_body("cat /etc/passwd", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (_, pending) = post(&harness, &body, Some(&sig)).await;
    let id = pending["id"].as_str().expect("id").to_string();

    // the operator approves (CLI path): grant in, request + mapping gone
    harness
        .grants
        .put(
            &Grant {
                agent: "agent1".into(),
                family: "cat".into(),
                target_host: "host1".into(),
            },
            std::time::Duration::from_secs(3600),
        )
        .await
        .expect("grant");
    harness
        .requests
        .delete("agent1", "cat", "host1")
        .await
        .expect("delete");
    harness
        .requests
        .mapping_delete(&id)
        .await
        .expect("mapping delete");

    // /api/status now answers granted (the poll's release), and the id is dead
    let status_sig = sign_ns(&pair.key, body.as_bytes(), STATUS_NAMESPACE);
    let (_, json) = post_status(&harness, &body, Some(&status_sig)).await;
    assert_eq!(json["statut"], "granted");
    assert_eq!(harness.requests.mapping_get(&id).await.expect("get"), None);

    // after the grant lapses too, nothing re-resolves — declined, honestly
    clock.advance(Duration::from_secs(3601));
    let status_sig = sign_ns(&pair.key, body.as_bytes(), STATUS_NAMESPACE);
    let (_, json) = post_status(&harness, &body, Some(&status_sig)).await;
    assert_eq!(json["statut"], "declined");
}

#[tokio::test]
async fn status_refuses_missing_header_wrong_key_and_command_namespace() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["cat"]);
    let harness = harness(config);
    let body = request_body("cat /etc/passwd", "host1", "agent");

    let (status, json) = post_status(&harness, &body, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 6);

    let other = keypair();
    let sig = sign_ns(&other.key, body.as_bytes(), STATUS_NAMESPACE);
    let (_, json) = post_status(&harness, &body, Some(&sig)).await;
    assert_eq!(json["statut"], "refused");

    // a captured /api/command body+signature must not replay onto /api/status
    let command_sig = sign(&pair.key, body.as_bytes());
    let (_, json) = post_status(&harness, &body, Some(&command_sig)).await;
    assert_eq!(json["statut"], "refused", "namespace mismatch is refused");

    // and the same body under STATUS_NAMESPACE works
    let status_sig = sign_ns(&pair.key, body.as_bytes(), STATUS_NAMESPACE);
    let (_, json) = post_status(&harness, &body, Some(&status_sig)).await;
    assert_eq!(json["statut"], "declined");
}

#[tokio::test]
async fn status_granted_wins_when_grant_and_open_request_coexist() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["cat"]);
    let harness = harness(config);
    let body = request_body("cat /etc/passwd", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    // the precedence collision: an open request AND a live grant on one scope
    let (_, pending) = post(&harness, &body, Some(&sig)).await;
    assert_eq!(pending["statut"], "pending");
    harness
        .grants
        .put(
            &Grant {
                agent: "agent1".into(),
                family: "cat".into(),
                target_host: "host1".into(),
            },
            std::time::Duration::from_secs(3600),
        )
        .await
        .expect("grant");

    let status_sig = sign_ns(&pair.key, body.as_bytes(), STATUS_NAMESPACE);
    let (status, json) = post_status(&harness, &body, Some(&status_sig)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "granted", "grant outranks the open request");
    assert!(
        harness.logs.decisions().is_empty(),
        "/api/status is read-only — nothing journaled"
    );
}
