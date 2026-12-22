mod harness;
use application::ports::{CredsProvider, LogStore, SignerClient};
use axum::http::StatusCode;
use domain::error::CoreError;
use domain::model::{CommandStatus, DecisionOutcome, Grant, SignatureRequest, SshCreds};
use fixtures::{keypair, sign};
use harness::command::{config_for, config_for_pinned, harness, post, request_body};
use std::sync::Arc;
use std::time::Duration;

#[tokio::test]
async fn granted_ldanger_executes_and_journals_auto_grant() {
    let pair = keypair();
    let config = config_for_pinned("agent1", &pair.public, &["host1"], &["docker restart"]);
    let harness = harness(config);
    harness
        .grants
        .put(
            &Grant {
                agent: "agent1".into(),
                family: "docker restart".into(),
                target_host: "host1".into(),
            },
            std::time::Duration::from_secs(3600),
        )
        .await
        .expect("grant");
    let body = request_body("docker restart nginx", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "executed");
    assert!(
        json["sortie"].as_str().unwrap().contains("fake-exec"),
        "the granted command ran: {json}"
    );
    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1, "one command row");
    assert_eq!(rows[0].status, CommandStatus::Executed);
    assert_eq!(rows[0].agent, "agent1");
    assert_eq!(rows[0].family, "docker restart");
    assert_eq!(rows[0].command_raw, "docker restart nginx");
    let decisions = harness.logs.decisions();
    assert_eq!(decisions.len(), 1, "one decision row");
    assert_eq!(decisions[0].outcome, DecisionOutcome::AutoGrant);
    assert_eq!(decisions[0].decided_by, "auto_grant");
    assert_eq!(decisions[0].agent, "agent1");
    assert_eq!(decisions[0].family, "docker restart");
    assert!(
        decisions[0].grant_ttl.is_some(),
        "the auto_grant decision carries the grant's remaining TTL"
    );
}

#[tokio::test]
async fn granted_ldanger_signer_refusal_denies_and_executes_nothing() {
    struct FailingSigner;

    #[async_trait::async_trait]
    impl SignerClient for FailingSigner {
        async fn sign(&self, _request: &SignatureRequest) -> Result<Vec<u8>, CoreError> {
            Err(CoreError::Signer("refused: grant mismatch".into()))
        }
    }

    let pair = keypair();
    let config = config_for_pinned("agent1", &pair.public, &["host1"], &["docker restart"]);
    let mut harness = harness(config);
    harness.state.signer = Arc::new(FailingSigner);
    harness
        .grants
        .put(
            &Grant {
                agent: "agent1".into(),
                family: "docker restart".into(),
                target_host: "host1".into(),
            },
            std::time::Duration::from_secs(3600),
        )
        .await
        .expect("grant");
    let body = request_body("docker restart nginx", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    // hard refusal, never executed — the signer is the enforcement point
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(json["statut"], "error");
    assert_eq!(json["code_retour"], 9);
    assert!(
        json["raison"]
            .as_str()
            .unwrap()
            .contains("execution failed"),
        "the signer reason is a fixed string: {json}"
    );
    assert!(
        json.get("sortie").is_none(),
        "no output without execution: {json}"
    );
    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1, "the refusal is audited");
    assert_eq!(rows[0].status, CommandStatus::Denied);
}

#[tokio::test]
async fn granted_ldanger_decision_journal_failure_reports_error() {
    struct DecisionFailingLogs;

    #[async_trait::async_trait]
    impl LogStore for DecisionFailingLogs {
        async fn append_command(
            &self,
            _record: &domain::model::CommandRecord,
        ) -> Result<(), CoreError> {
            Ok(())
        }
        async fn append_decision(
            &self,
            _record: &domain::model::DecisionRecord,
        ) -> Result<(), CoreError> {
            Err(CoreError::LogStore("postgres down".into()))
        }
        async fn search(
            &self,
            _filter: &domain::model::LogFilter,
        ) -> Result<Vec<domain::model::CommandRecord>, CoreError> {
            Ok(vec![])
        }
        async fn chain_commands(
            &self,
        ) -> Result<Vec<domain::hash_chain::ChainEntry<domain::model::CommandRecord>>, CoreError>
        {
            Ok(vec![])
        }
        async fn chain_decisions(
            &self,
        ) -> Result<Vec<domain::hash_chain::ChainEntry<domain::model::DecisionRecord>>, CoreError>
        {
            Ok(vec![])
        }
    }

    let pair = keypair();
    let config = config_for_pinned("agent1", &pair.public, &["host1"], &["docker restart"]);
    let mut harness = harness(config);
    harness.state.logs = Arc::new(DecisionFailingLogs);
    harness
        .grants
        .put(
            &Grant {
                agent: "agent1".into(),
                family: "docker restart".into(),
                target_host: "host1".into(),
            },
            std::time::Duration::from_secs(3600),
        )
        .await
        .expect("grant");
    let body = request_body("docker restart nginx", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    // the command ran but the decision could not be journaled — honest 9
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(json["statut"], "error");
    assert_eq!(json["code_retour"], 9);
}

#[tokio::test]
async fn granted_ldanger_creds_failure_returns_500() {
    struct FailingCreds;

    #[async_trait::async_trait]
    impl CredsProvider for FailingCreds {
        async fn get_ssh_creds(
            &self,
            _target_host: &str,
            _user: &str,
        ) -> Result<(SshCreds, Duration), CoreError> {
            Err(CoreError::Creds("openbao unreachable".into()))
        }
    }

    let pair = keypair();
    let config = config_for_pinned("agent1", &pair.public, &["host1"], &["docker restart"]);
    let mut harness = harness(config);
    harness.state.creds = Arc::new(FailingCreds);
    harness
        .grants
        .put(
            &Grant {
                agent: "agent1".into(),
                family: "docker restart".into(),
                target_host: "host1".into(),
            },
            std::time::Duration::from_secs(3600),
        )
        .await
        .expect("grant");
    let body = request_body("docker restart nginx", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(json["statut"], "error");
    assert_eq!(json["code_retour"], 9);
    assert!(
        json.get("sortie").is_none(),
        "no output without execution: {json}"
    );
}

#[tokio::test]
async fn granted_ldanger_without_pinned_host_refuses_before_the_signer() {
    let pair = keypair();
    // no pinned host key in config — the signer refuses to bind
    let config = config_for("agent1", &pair.public, &["host1"], &["docker restart"]);
    let harness = harness(config);
    harness
        .grants
        .put(
            &Grant {
                agent: "agent1".into(),
                family: "docker restart".into(),
                target_host: "host1".into(),
            },
            std::time::Duration::from_secs(3600),
        )
        .await
        .expect("grant");
    let body = request_body("docker restart nginx", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(json["statut"], "error");
    assert_eq!(json["code_retour"], 9);
    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1, "the refusal is audited");
    assert_eq!(rows[0].status, CommandStatus::Denied);
}
