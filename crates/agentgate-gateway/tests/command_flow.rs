//! Full L1 flow against in-process router + fakes behind every port — no
//! real services. Each test signs real requests with a real generated key.

use agentgate_core::config::GatewayConfig;
use agentgate_core::error::CoreError;
use agentgate_core::model::{
    Command, CommandStatus, DecisionOutcome, ExecOutput, Grant, SignatureRequest, SshCreds,
};
use agentgate_core::ports::{CredsProvider, GrantStore, LogStore, SignerClient, TargetExecutor};
use agentgate_fakes::{
    FakeApprovalStore, FakeCredsProvider, FakeGrantStore, FakeLogStore, FakeSignerClient,
    FakeTargetExecutor,
};
use agentgate_gateway::api::{router, AppState};
use agentgate_gateway::auth::{parse_registered_keys, AUTH_NAMESPACE};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use rand_core::OsRng;
use ssh_key::{Algorithm, HashAlg, PrivateKey};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tower::ServiceExt;

struct KeyPair {
    key: PrivateKey,
    public: String,
}

fn keypair() -> KeyPair {
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).expect("keygen");
    let public = key.public_key().to_openssh().expect("openssh");
    KeyPair { key, public }
}

fn sign(key: &PrivateKey, body: &[u8]) -> String {
    let sig = key
        .sign(AUTH_NAMESPACE, HashAlg::Sha256, body)
        .expect("sign");
    BASE64.encode(sig.to_pem(ssh_key::LineEnding::LF).expect("pem"))
}

fn config_for(name: &str, public: &str, hosts: &[&str], families: &[&str]) -> GatewayConfig {
    let hosts = hosts
        .iter()
        .map(|h| format!("\"{h}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let families = families
        .iter()
        .map(|f| format!("\"{f}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let toml = format!(
        r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"

[[agents]]
name = "{name}"
public_key = "{public}"
allowed_hosts = [{hosts}]
allowed_families = [{families}]
"#
    );
    GatewayConfig::from_toml(&toml).expect("config must parse")
}

/// Config like `config_for`, with the pinned host key for `node1`.
fn config_for_pinned(name: &str, public: &str, hosts: &[&str], families: &[&str]) -> GatewayConfig {
    let mut config = config_for(name, public, hosts, families);
    config.hosts.push(agentgate_core::config::HostConfig {
        host: "node1".into(),
        host_key: "ssh-ed25519 AAAA_PINNED node1".into(),
    });
    config
}

/// Config registering several agents, all authorized on node1 for `df`.
fn config_with_agents(agents: &[(&str, &str)]) -> GatewayConfig {
    let mut toml = r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
"#
    .to_string();
    for (name, public) in agents {
        toml.push_str(&format!(
            r#"
[[agents]]
name = "{name}"
public_key = "{public}"
allowed_hosts = ["node1"]
allowed_families = ["df"]
"#
        ));
    }
    GatewayConfig::from_toml(&toml).expect("config must parse")
}

struct Harness {
    state: AppState,
    logs: Arc<FakeLogStore>,
    grants: Arc<dyn GrantStore>,
    requests: Arc<FakeApprovalStore>,
}

fn harness(config: GatewayConfig) -> Harness {
    harness_with_grants(config, Arc::new(FakeGrantStore::default()))
}

fn harness_with_grants(config: GatewayConfig, grants: Arc<dyn GrantStore>) -> Harness {
    let keys = parse_registered_keys(&config).expect("keys must parse");
    let logs = Arc::new(FakeLogStore::default());
    let requests = Arc::new(FakeApprovalStore::default());
    let grants_handle = grants.clone();
    let state = AppState {
        config,
        keys,
        creds: Arc::new(FakeCredsProvider),
        targets: Arc::new(FakeTargetExecutor),
        logs: logs.clone(),
        grants,
        requests: requests.clone(),
        signer: Arc::new(FakeSignerClient),
    };
    Harness {
        state,
        logs,
        grants: grants_handle,
        requests,
    }
}

async fn post(
    harness: &Harness,
    body: &str,
    signature: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/command")
        .header("content-type", "application/json");
    if let Some(sig) = signature {
        builder = builder.header("X-Agent-Signature", sig);
    }
    let request = builder.body(Body::from(body.to_string())).unwrap();
    let response = router(harness.state.clone())
        .oneshot(request)
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    (status, json)
}

fn request_body(commande: &str, cible: &str, user: &str) -> String {
    request_body_with_ts(commande, cible, user, current_ts())
}

fn request_body_with_ts(commande: &str, cible: &str, user: &str, ts: u64) -> String {
    format!("{{\"commande\":\"{commande}\",\"cible\":\"{cible}\",\"user\":\"{user}\",\"ts\":{ts}}}")
}

fn current_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[tokio::test]
async fn l1_success_returns_redacted_sortie_and_journals() {
    let pair = keypair();
    let config = config_for("opencode", &pair.public, &["node1"], &["df"]);
    let harness = harness(config);
    let body = request_body("df -h", "node1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "executed");
    assert_eq!(json["code_retour"], 0);
    assert_eq!(json["sortie"], "fake-exec: df -h");

    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.agent, "opencode");
    assert_eq!(row.target_host, "node1");
    assert_eq!(row.level, agentgate_core::model::Level::L1);
    assert_eq!(row.family, "df");
    assert_eq!(row.command_raw, "df -h");
    assert_eq!(row.status, CommandStatus::Executed);
    assert_eq!(row.exit_code, Some(0));
    assert_eq!(row.decision_id, None);
    // the journal carries no output at all — not even the redacted one
    assert!(!format!("{row:?}").contains("fake-exec"));
}

#[tokio::test]
async fn l1_sortie_is_redacted_and_secrets_never_reach_log_or_response() {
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
    let config = config_for("opencode", &pair.public, &["node1"], &["df"]);
    let mut harness = harness(config);
    harness.state.targets = Arc::new(SecretExecutor);

    let body = request_body("df -h", "node1", "agent");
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
async fn bad_signature_refuses_without_journaling() {
    let pair = keypair();
    let other = keypair();
    let config = config_for("opencode", &pair.public, &["node1"], &["df"]);
    let harness = harness(config);
    let body = request_body("df -h", "node1", "agent");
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
    let config = config_for("opencode", &pair.public, &["node1"], &["df"]);
    let harness = harness(config);
    let body = request_body("df -h", "node1", "agent");

    let (status, json) = post(&harness, &body, None).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 6);
    assert!(harness.logs.commands().is_empty());
}

#[tokio::test]
async fn unauthorized_agent_on_host_is_refused_and_journaled() {
    let pair = keypair();
    let config = config_for("opencode", &pair.public, &["node2"], &["df"]);
    let harness = harness(config);
    let body = request_body("df -h", "node1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 6);
    assert!(
        json["raison"].as_str().unwrap().contains("not authorized"),
        "{json}"
    );

    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].agent, "opencode");
    assert_eq!(rows[0].target_host, "node1");
    assert_eq!(rows[0].status, CommandStatus::Denied);
    assert_eq!(rows[0].exit_code, None);
    assert_eq!(rows[0].decision_id, None);
    assert!(harness.logs.decisions().is_empty());
}

#[tokio::test]
async fn l2_requires_approval_and_journals_pending() {
    let pair = keypair();
    let config = config_for("opencode", &pair.public, &["node1"], &["cat"]);
    let harness = harness(config);
    let body = request_body("cat /etc/passwd", "node1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "pending");
    assert_eq!(json["code_retour"], 7);
    assert!(json.get("sortie").is_none(), "{json}");
    assert!(json.get("raison").is_none(), "{json}");

    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].level, agentgate_core::model::Level::L2);
    assert_eq!(rows[0].family, "cat");
    assert_eq!(rows[0].status, CommandStatus::Pending);
    assert_eq!(rows[0].exit_code, None);
    assert!(harness.logs.decisions().is_empty());

    let requests = harness.requests.requests();
    assert_eq!(requests.len(), 1, "one open request per scope");
    assert_eq!(requests[0].agent, "opencode");
    assert_eq!(requests[0].target_host, "node1");
    assert_eq!(requests[0].family, "cat");
    assert_eq!(requests[0].level, agentgate_core::model::Level::L2);
    assert_eq!(requests[0].command_raw, "cat /etc/passwd");
}

#[tokio::test]
async fn second_submission_while_request_open_is_not_duplicated() {
    let pair = keypair();
    let config = config_for("opencode", &pair.public, &["node1"], &["cat"]);
    let harness = harness(config);
    let body = request_body("cat /etc/passwd", "node1", "agent");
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
async fn forbidden_l3_refuses_immediately_without_creating_a_request() {
    let pair = keypair();
    let config = config_for("opencode", &pair.public, &["node1"], &["rm"]);
    let harness = harness(config);
    let body = request_body("rm -rf /", "node1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 6);
    assert!(
        harness.requests.requests().is_empty(),
        "forbidden commands create no request"
    );
    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, CommandStatus::Denied);
}

#[tokio::test]
async fn grant_check_failure_fails_closed() {
    struct FailingGrantStore;
    #[async_trait::async_trait]
    impl GrantStore for FailingGrantStore {
        async fn put(&self, _grant: &Grant, _ttl: Duration) -> Result<(), CoreError> {
            Err(CoreError::GrantStore("injected failure".into()))
        }
        async fn check(
            &self,
            _agent: &str,
            _family: &str,
            _target_host: &str,
        ) -> Result<Option<Duration>, CoreError> {
            Err(CoreError::GrantStore("injected failure".into()))
        }
    }

    let pair = keypair();
    let config = config_for("opencode", &pair.public, &["node1"], &["cat"]);
    let harness = harness_with_grants(config, Arc::new(FailingGrantStore));
    let body = request_body("cat /etc/passwd", "node1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    // fail-closed: Redis failure must not degrade to "no grant"
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(json["statut"], "error");
    assert_eq!(json["code_retour"], 9);
    assert!(
        harness.requests.requests().is_empty(),
        "no request on fail-closed"
    );
    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1, "the attempt is audited");
    assert_eq!(rows[0].status, CommandStatus::Denied);
}

#[tokio::test]
async fn granted_l3_executes_and_journals_auto_grant() {
    let pair = keypair();
    let config = config_for_pinned("opencode", &pair.public, &["node1"], &["docker restart"]);
    let harness = harness(config);
    harness
        .grants
        .put(
            &Grant {
                agent: "opencode".into(),
                family: "docker restart".into(),
                target_host: "node1".into(),
            },
            std::time::Duration::from_secs(3600),
        )
        .await
        .expect("grant");
    let body = request_body("docker restart nginx", "node1", "agent");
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
    assert_eq!(rows[0].agent, "opencode");
    assert_eq!(rows[0].family, "docker restart");
    assert_eq!(rows[0].command_raw, "docker restart nginx");
    let decisions = harness.logs.decisions();
    assert_eq!(decisions.len(), 1, "one decision row");
    assert_eq!(decisions[0].outcome, DecisionOutcome::AutoGrant);
    assert_eq!(decisions[0].decided_by, "auto_grant");
    assert_eq!(decisions[0].agent, "opencode");
    assert_eq!(decisions[0].family, "docker restart");
    assert!(
        decisions[0].grant_ttl.is_some(),
        "the auto_grant decision carries the grant's remaining TTL"
    );
}

#[tokio::test]
async fn granted_l3_signer_refusal_denies_and_executes_nothing() {
    struct FailingSigner;

    #[async_trait::async_trait]
    impl SignerClient for FailingSigner {
        async fn sign(&self, _request: &SignatureRequest) -> Result<Vec<u8>, CoreError> {
            Err(CoreError::Signer("refused: grant mismatch".into()))
        }
    }

    let pair = keypair();
    let config = config_for_pinned("opencode", &pair.public, &["node1"], &["docker restart"]);
    let mut harness = harness(config);
    harness.state.signer = Arc::new(FailingSigner);
    harness
        .grants
        .put(
            &Grant {
                agent: "opencode".into(),
                family: "docker restart".into(),
                target_host: "node1".into(),
            },
            std::time::Duration::from_secs(3600),
        )
        .await
        .expect("grant");
    let body = request_body("docker restart nginx", "node1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    // hard refusal, never executed — the signer is the enforcement point
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(json["statut"], "error");
    assert_eq!(json["code_retour"], 9);
    assert!(
        json["raison"].as_str().unwrap().contains("grant mismatch"),
        "the signer reason is reported: {json}"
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
async fn granted_l3_decision_journal_failure_reports_error() {
    struct DecisionFailingLogs;

    #[async_trait::async_trait]
    impl LogStore for DecisionFailingLogs {
        async fn append_command(
            &self,
            _record: &agentgate_core::model::CommandRecord,
        ) -> Result<(), CoreError> {
            Ok(())
        }
        async fn append_decision(
            &self,
            _record: &agentgate_core::model::DecisionRecord,
        ) -> Result<(), CoreError> {
            Err(CoreError::LogStore("postgres down".into()))
        }
        async fn search(
            &self,
            _filter: &agentgate_core::model::LogFilter,
        ) -> Result<Vec<agentgate_core::model::CommandRecord>, CoreError> {
            Ok(vec![])
        }
    }

    let pair = keypair();
    let config = config_for_pinned("opencode", &pair.public, &["node1"], &["docker restart"]);
    let mut harness = harness(config);
    harness.state.logs = Arc::new(DecisionFailingLogs);
    harness
        .grants
        .put(
            &Grant {
                agent: "opencode".into(),
                family: "docker restart".into(),
                target_host: "node1".into(),
            },
            std::time::Duration::from_secs(3600),
        )
        .await
        .expect("grant");
    let body = request_body("docker restart nginx", "node1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    // the command ran but the decision could not be journaled — honest 9
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(json["statut"], "error");
    assert_eq!(json["code_retour"], 9);
}

#[tokio::test]
async fn granted_l3_creds_failure_returns_500() {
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
    let config = config_for_pinned("opencode", &pair.public, &["node1"], &["docker restart"]);
    let mut harness = harness(config);
    harness.state.creds = Arc::new(FailingCreds);
    harness
        .grants
        .put(
            &Grant {
                agent: "opencode".into(),
                family: "docker restart".into(),
                target_host: "node1".into(),
            },
            std::time::Duration::from_secs(3600),
        )
        .await
        .expect("grant");
    let body = request_body("docker restart nginx", "node1", "agent");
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
async fn granted_l3_without_pinned_host_refuses_before_the_signer() {
    let pair = keypair();
    // no pinned host key in config — the signer refuses to bind
    let config = config_for("opencode", &pair.public, &["node1"], &["docker restart"]);
    let harness = harness(config);
    harness
        .grants
        .put(
            &Grant {
                agent: "opencode".into(),
                family: "docker restart".into(),
                target_host: "node1".into(),
            },
            std::time::Duration::from_secs(3600),
        )
        .await
        .expect("grant");
    let body = request_body("docker restart nginx", "node1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(json["statut"], "error");
    assert_eq!(json["code_retour"], 9);
    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1, "the refusal is audited");
    assert_eq!(rows[0].status, CommandStatus::Denied);
}

#[tokio::test]
async fn malformed_body_with_valid_signature_is_400() {
    let pair = keypair();
    let config = config_for("opencode", &pair.public, &["node1"], &["df"]);
    let harness = harness(config);
    let body = r#"{"commande":"df -h"}"#; // missing cible and user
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
    let config = config_for("opencode", &pair.public, &["node1"], &["df"]);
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
async fn forbidden_pattern_is_refused_before_approval_and_journaled_denied() {
    // A registered key authorizes nothing past the forbidden patterns: the
    // refusal is definitive, so no approval request is ever created.
    let pair = keypair();
    let config = config_for("opencode", &pair.public, &["node1"], &["df"]);
    let harness = harness(config);
    let body = request_body("rm -rf /", "node1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 6);
    assert!(
        json["raison"].as_str().unwrap().contains("forbidden"),
        "{json}"
    );

    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, CommandStatus::Denied);
    assert_eq!(rows[0].level, agentgate_core::model::Level::L3);
    assert!(harness.logs.decisions().is_empty());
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
    let config = config_for("opencode", &pair.public, &["node1"], &["df"]);
    let mut harness = harness(config);
    harness.state.targets = Arc::new(FailExecutor);
    let body = request_body("df -h", "node1", "agent");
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
async fn clean_l3_pends_approval_without_calling_executor() {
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
    let config = config_for("opencode", &pair.public, &["node1"], &["docker restart"]);
    let mut harness = harness(config);
    harness.state.targets = Arc::new(ExplodingExecutor);
    let body = request_body("docker restart nginx", "node1", "agent");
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
    let config = config_for("opencode", &pair.public, &["node1"], &["df"]);
    let mut harness = harness(config);
    harness.state.targets = Arc::new(NoisyExecutor);
    let body = request_body("df -h", "node1", "agent");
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
async fn signature_attributes_journal_to_the_signing_agent_not_the_first() {
    let opencode = keypair();
    let hermes = keypair();
    let config = config_with_agents(&[("opencode", &opencode.public), ("hermes", &hermes.public)]);
    let harness = harness(config);
    let body = request_body("df -h", "node1", "agent");
    // signed by the second registered agent — identity comes from the key, not order
    let sig = sign(&hermes.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "executed");

    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].agent, "hermes");
}

#[tokio::test]
async fn revoked_key_removed_from_config_is_refused_end_to_end() {
    let opencode = keypair();
    let hermes = keypair();
    // both were registered; hermes's key has been removed from the matrix
    let config = config_with_agents(&[("opencode", &opencode.public)]);
    let harness = harness(config);
    let body = request_body("df -h", "node1", "agent");

    let sig = sign(&hermes.key, body.as_bytes());
    let (status, json) = post(&harness, &body, Some(&sig)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 6);

    // the remaining agent is untouched by the revocation
    let sig = sign(&opencode.key, body.as_bytes());
    let (status, json) = post(&harness, &body, Some(&sig)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "executed");
    assert_eq!(json["code_retour"], 0);

    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].agent, "opencode");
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
    let config = config_for("opencode", &pair.public, &["node1"], &["df"]);
    let mut harness = harness(config);
    harness.state.targets = Arc::new(FailingExecutor);
    let body = request_body("df -h", "node1", "agent");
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

#[tokio::test]
async fn stale_timestamp_is_refused() {
    let pair = keypair();
    let config = config_for("opencode", &pair.public, &["node1"], &["df"]);
    let harness = harness(config);
    let body = request_body_with_ts("df -h", "node1", "agent", current_ts() - 600);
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
    let config = config_for("opencode", &pair.public, &["node1"], &["df"]);
    let harness = harness(config);
    let body = r#"{"commande":"df -h","cible":"node1","user":"agent"}"#.to_string();
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 6);
}

#[tokio::test]
async fn host_pin_matches_full_strings_only() {
    let pair = keypair();
    // allowed on node1:2222, pinned only on "node1" — a partial match must not
    // bind the signer to node1's key for a different target string
    let mut config = config_for(
        "opencode",
        &pair.public,
        &["node1:2222"],
        &["docker restart"],
    );
    config.hosts.push(agentgate_core::config::HostConfig {
        host: "node1".into(),
        host_key: "ssh-ed25519 AAAA_PINNED node1".into(),
    });
    let harness = harness(config);
    harness
        .grants
        .put(
            &Grant {
                agent: "opencode".into(),
                family: "docker restart".into(),
                target_host: "node1:2222".into(),
            },
            std::time::Duration::from_secs(3600),
        )
        .await
        .expect("grant");
    // the grant covers "node1:2222" exactly — honored — but the pin in
    // config is "node1": the signer must bind to the exact target's key.
    // A different string must not fall back to another host's pin.
    let body = request_body("docker restart nginx", "node1:2222", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(json["statut"], "error");
    assert_eq!(json["code_retour"], 9);
    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1, "the refusal is audited");
    assert_eq!(rows[0].status, CommandStatus::Denied);
}
