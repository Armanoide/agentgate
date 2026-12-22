mod harness;
use application::ports::TargetExecutor;
use axum::http::StatusCode;
use domain::error::CoreError;
use domain::model::{Command, CommandStatus, ExecOutput, SshCreds};
use fixtures::{keypair, sign};
use harness::command::{config_for, harness, post, request_body};
use std::sync::Arc;

#[tokio::test]
async fn lsafe_success_returns_redacted_sortie_and_journals() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["df"]);
    let harness = harness(config);
    let body = request_body("df -h", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "executed");
    assert_eq!(json["code_retour"], 0);
    assert_eq!(json["sortie"], "fake-exec: df -h");

    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.agent, "agent1");
    assert_eq!(row.target_host, "host1");
    assert_eq!(row.level, domain::model::Level::LSafe);
    assert_eq!(row.family, "df");
    assert_eq!(row.command_raw, "df -h");
    assert_eq!(row.status, CommandStatus::Executed);
    assert_eq!(row.exit_code, Some(0));
    assert_eq!(row.decision_id, None);
    // the journal carries no output at all — not even the redacted one
    assert!(!format!("{row:?}").contains("fake-exec"));
}

#[tokio::test]
async fn lsafe_sortie_is_redacted_and_secrets_never_reach_log_or_response() {
    struct SecretExecutor;
    #[async_trait::async_trait]
    impl TargetExecutor for SecretExecutor {
        async fn execute(
            &self,
            command: &Command,
            _creds: &SshCreds,
        ) -> Result<ExecOutput, CoreError> {
            Ok(ExecOutput {
                stdout: format!("password=hunter2 token=abc123 {}", command.raw),
                stderr: String::new(),
                exit_code: 0,
            })
        }
    }

    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["df"]);
    let mut harness = harness(config);
    harness.state.targets = Arc::new(SecretExecutor);

    let body = request_body("df -h", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "executed");
    let sortie = json["sortie"].as_str().expect("sortie");
    assert!(!sortie.contains("hunter2"), "{sortie}");
    assert!(!sortie.contains("abc123"), "{sortie}");
    assert!(sortie.contains("[REDACTED]"), "{sortie}");

    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1);
    assert!(!format!("{:?}", rows[0]).contains("hunter2"));
    assert!(!format!("{:?}", rows[0]).contains("abc123"));
}

#[tokio::test]
async fn nonzero_target_exit_code_agrees_between_response_and_journal() {
    struct FailExecutor;
    #[async_trait::async_trait]
    impl TargetExecutor for FailExecutor {
        async fn execute(
            &self,
            _command: &Command,
            _creds: &SshCreds,
        ) -> Result<ExecOutput, CoreError> {
            Ok(ExecOutput {
                stdout: String::new(),
                stderr: "command not found".to_string(),
                exit_code: 1,
            })
        }
    }

    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["df"]);
    let mut harness = harness(config);
    harness.state.targets = Arc::new(FailExecutor);
    let body = request_body("df -h", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "executed");
    assert_eq!(json["code_retour"], 1);

    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, CommandStatus::Executed);
    assert_eq!(rows[0].exit_code, Some(1));
}

#[tokio::test]
async fn stderr_reaches_sortie() {
    struct NoisyExecutor;
    #[async_trait::async_trait]
    impl TargetExecutor for NoisyExecutor {
        async fn execute(
            &self,
            _command: &Command,
            _creds: &SshCreds,
        ) -> Result<ExecOutput, CoreError> {
            Ok(ExecOutput {
                stdout: "on stdout".to_string(),
                stderr: "some stderr token=abc123".to_string(),
                exit_code: 0,
            })
        }
    }

    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["df"]);
    let mut harness = harness(config);
    harness.state.targets = Arc::new(NoisyExecutor);
    let body = request_body("df -h", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "executed");
    let sortie = json["sortie"].as_str().expect("sortie");
    assert!(sortie.contains("some stderr"), "{sortie}");
    // redaction covers stderr too, not just stdout
    assert!(sortie.contains("[REDACTED]"), "{sortie}");
    assert!(!sortie.contains("abc123"), "{sortie}");
}

#[tokio::test]
async fn executor_error_journals_denied_and_returns_500_error_shape() {
    struct FailingExecutor;
    #[async_trait::async_trait]
    impl TargetExecutor for FailingExecutor {
        async fn execute(
            &self,
            _command: &Command,
            _creds: &SshCreds,
        ) -> Result<ExecOutput, CoreError> {
            Err(CoreError::Ssh("connection reset by peer".to_string()))
        }
    }

    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["df"]);
    let mut harness = harness(config);
    harness.state.targets = Arc::new(FailingExecutor);
    let body = request_body("df -h", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(json["statut"], "error");
    assert_eq!(json["raison"], "execution failed");
    assert_eq!(json["code_retour"], 9);
    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1, "a failed execution is audited");
    assert_eq!(rows[0].status, CommandStatus::Denied);
}
