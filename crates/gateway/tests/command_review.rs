mod harness;
use application::ports::{ApprovalStore, TargetExecutor};
use axum::http::StatusCode;
use domain::error::CoreError;
use domain::model::{Command, CommandStatus, ExecOutput, SshCreds};
use fixtures::{keypair, sign};
use harness::command::{config_for, harness, post, request_body};
use std::sync::Arc;

#[tokio::test]
async fn lreview_requires_approval_and_journals_pending() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["cat"]);
    let harness = harness(config);
    let body = request_body("cat /etc/passwd", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "pending");
    assert_eq!(json["code_retour"], 7);
    assert!(json.get("sortie").is_none(), "{json}");
    assert!(json.get("raison").is_none(), "{json}");

    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].level, domain::model::Level::LReview);
    assert_eq!(rows[0].family, "cat");
    assert_eq!(rows[0].status, CommandStatus::Pending);
    assert_eq!(rows[0].exit_code, None);
    assert!(harness.logs.decisions().is_empty());

    let requests = harness.requests.requests();
    assert_eq!(requests.len(), 1, "one open request per scope");
    assert_eq!(requests[0].agent, "agent1");
    assert_eq!(requests[0].target_host, "host1");
    assert_eq!(requests[0].family, "cat");
    assert_eq!(requests[0].level, domain::model::Level::LReview);
    assert_eq!(requests[0].command_raw, "cat /etc/passwd");
}

#[tokio::test]
async fn secrets_in_command_are_redacted_in_journal_and_queue() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["cat"]);
    let harness = harness(config);
    let body = request_body(
        "cat /etc/app.conf password=hunter2 Authorization: Bearer secret-token",
        "host1",
        "agent",
    );
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "pending");

    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].family, "cat");
    assert_eq!(rows[0].level, domain::model::Level::LReview);
    assert!(
        !rows[0].command_raw.contains("hunter2"),
        "{}",
        rows[0].command_raw
    );
    assert!(
        !rows[0].command_raw.contains("secret-token"),
        "{}",
        rows[0].command_raw
    );
    assert!(
        rows[0].command_raw.contains("[REDACTED]"),
        "{}",
        rows[0].command_raw
    );

    let requests = harness.requests.requests();
    assert_eq!(requests.len(), 1);
    assert!(!requests[0].command_raw.contains("hunter2"));
    assert!(!requests[0].command_raw.contains("secret-token"));
    assert!(requests[0].command_raw.contains("[REDACTED]"));
}

#[tokio::test]
async fn second_submission_while_request_open_is_not_duplicated() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["cat"]);
    let harness = harness(config);
    let body = request_body("cat /etc/passwd", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (_, first) = post(&harness, &body, Some(&sig)).await;
    let (_, second) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(first["code_retour"], 7);
    assert_eq!(second["code_retour"], 7);
    let requests = harness.requests.requests();
    assert_eq!(requests.len(), 1, "no duplicate while a request is open");
    // both submissions are journaled — each attempt lands in the audit trail
    assert_eq!(harness.logs.commands().len(), 2);
}

#[tokio::test]
async fn clean_ldanger_pends_approval_without_calling_executor() {
    struct ExplodingExecutor;
    #[async_trait::async_trait]
    impl TargetExecutor for ExplodingExecutor {
        async fn execute(
            &self,
            command: &Command,
            _creds: &SshCreds,
        ) -> Result<ExecOutput, CoreError> {
            panic!("pending approval must never execute: {}", command.raw)
        }
    }

    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["docker restart"]);
    let mut harness = harness(config);
    harness.state.targets = Arc::new(ExplodingExecutor);
    let body = request_body("docker restart nginx", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "pending");
    assert_eq!(json["code_retour"], 7);

    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, CommandStatus::Pending);
}

#[tokio::test]
async fn pending_response_carries_an_id_and_its_mapping() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["cat"]);
    let harness = harness(config);
    let body = request_body("cat /etc/passwd", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "pending");
    let id = json["id"].as_str().expect("pending carries an id");
    assert!(regex_lite_id(id), "id is 4+4 hex, got {id}");
    assert_eq!(
        harness
            .requests
            .mapping_get(id)
            .await
            .expect("mapping get")
            .expect("mapping persisted"),
        ("agent1".into(), "cat".into(), "host1".into())
    );
    // the stored request itself carries the id — the console reads it too
    assert_eq!(harness.requests.requests()[0].id.as_deref(), Some(id));
}

/// 4+4 hex check without pulling a regex dep into the test.
fn regex_lite_id(id: &str) -> bool {
    let mut parts = id.split('-');
    let (a, b) = (parts.next(), parts.next());
    parts.next().is_none()
        && [a, b]
            .iter()
            .all(|p| p.is_some_and(|p| p.len() == 4 && p.chars().all(|c| c.is_ascii_hexdigit())))
}

#[tokio::test]
async fn dedup_second_submission_returns_the_same_id() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["cat"]);
    let harness = harness(config);
    let body = request_body("cat /etc/passwd", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (_, first) = post(&harness, &body, Some(&sig)).await;
    let (_, second) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(first["statut"], "pending");
    assert_eq!(second["statut"], "pending");
    let id = first["id"].as_str().expect("first id");
    assert_eq!(
        second["id"].as_str(),
        Some(id),
        "same open request → same id, never a second one"
    );
    assert_eq!(harness.requests.requests().len(), 1, "no duplicate request");
}
