//! Full LSafe flow against in-process router + in-memory adapters behind every
//! port — no real services. Each test signs real requests with a real generated key.

use application::ports::{
    ApprovalStore, CredsProvider, GrantStore, LogStore, SignerClient, TargetExecutor,
};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use domain::config::GatewayConfig;
use domain::error::CoreError;
use domain::model::{
    Command, CommandStatus, DecisionOutcome, ExecOutput, Grant, SignatureRequest, SshCreds,
};
use fixtures::{keypair, sign};
use gateway::api::AppState;
use gateway::auth::{parse_registered_keys, STATUS_NAMESPACE};
use gateway::http_server::router;
use memory::{
    Clock, MemoryApprovalStore, MemoryClock, MemoryCredsProvider, MemoryGrantStore, MemoryLogStore,
    MemorySessionStore, MemorySignerClient, MemoryTargetExecutor, MemoryUserStore, SystemClock,
};
use ssh_key::{HashAlg, PrivateKey};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tower::ServiceExt;

/// `/api/status` carries its own namespace — a `/api/command` capture must not replay.
fn sign_status(key: &PrivateKey, body: &[u8]) -> String {
    let sig = key
        .sign(STATUS_NAMESPACE, HashAlg::Sha256, body)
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
# These flow cases exercise the family matrix — enforcement is off by default.
enforce_allowed_families = true

[[agents]]
name = "{name}"
public_key = "{public}"
allowed_hosts = [{hosts}]
allowed_families = [{families}]
"#
    );
    GatewayConfig::from_toml(&toml).expect("config must parse")
}

/// Config like `config_for`, with the pinned host key for `host1`.
fn config_for_pinned(name: &str, public: &str, hosts: &[&str], families: &[&str]) -> GatewayConfig {
    let mut config = config_for(name, public, hosts, families);
    config.hosts.push(domain::config::HostConfig {
        host: "host1".into(),
        host_key: "ssh-ed25519 AAAA_PINNED host1".into(),
    });
    config
}

/// Config registering several agents, all authorized on host1 for `df`.
fn config_with_agents(agents: &[(&str, &str)]) -> GatewayConfig {
    let mut toml = r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
enforce_allowed_families = true
"#
    .to_string();
    for (name, public) in agents {
        toml.push_str(&format!(
            r#"
[[agents]]
name = "{name}"
public_key = "{public}"
allowed_hosts = ["host1"]
allowed_families = ["df"]
"#
        ));
    }
    GatewayConfig::from_toml(&toml).expect("config must parse")
}

struct Harness {
    state: AppState,
    logs: Arc<MemoryLogStore>,
    grants: Arc<dyn GrantStore>,
    requests: Arc<MemoryApprovalStore>,
}

fn harness(config: GatewayConfig) -> Harness {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    harness_with_clock(config, clock)
}

/// Harness with an injected clock — expiry tests advance it instead of sleeping.
fn harness_with_clock(config: GatewayConfig, clock: Arc<dyn Clock>) -> Harness {
    harness_with_stores(
        config,
        Arc::new(MemoryGrantStore::with_clock(clock.clone())),
        Arc::new(MemoryApprovalStore::with_clock(clock)),
    )
}

fn harness_with_grants(config: GatewayConfig, grants: Arc<dyn GrantStore>) -> Harness {
    harness_with_stores(config, grants, Arc::new(MemoryApprovalStore::default()))
}

fn harness_with_stores(
    config: GatewayConfig,
    grants: Arc<dyn GrantStore>,
    requests: Arc<MemoryApprovalStore>,
) -> Harness {
    let keys = parse_registered_keys(&config).expect("keys must parse");
    let logs = Arc::new(MemoryLogStore::default());
    let grants_handle = grants.clone();
    let requests_handle = requests.clone();
    let state = AppState {
        config,
        keys,
        creds: Arc::new(MemoryCredsProvider),
        targets: Arc::new(MemoryTargetExecutor),
        logs: logs.clone(),
        grants,
        requests: requests_handle.clone(),
        signer: Arc::new(MemorySignerClient),
        users: Arc::new(MemoryUserStore::default()),
        sessions: Arc::new(MemorySessionStore::default()),
        queue_tx: tokio::sync::broadcast::channel(16).0,
        login_limiter: Arc::new(Default::default()),
        chain_cache: Arc::new(Default::default()),
    };
    Harness {
        state,
        logs,
        grants: grants_handle,
        requests: requests_handle,
    }
}

async fn post(
    harness: &Harness,
    body: &str,
    signature: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/api/command")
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

async fn post_status(
    harness: &Harness,
    body: &str,
    signature: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/api/status")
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

fn request_body(command: &str, host: &str, user: &str) -> String {
    request_body_with_ts(command, host, user, current_ts())
}

fn request_body_with_ts(command: &str, host: &str, user: &str, ts: u64) -> String {
    format!("{{\"command\":\"{command}\",\"host\":\"{host}\",\"user\":\"{user}\",\"ts\":{ts}}}")
}

fn current_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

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
async fn unauthorized_agent_on_host_is_refused_and_journaled() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host2"], &["df"]);
    let harness = harness(config);
    let body = request_body("df -h", "host1", "agent");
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
    assert_eq!(rows[0].agent, "agent1");
    assert_eq!(rows[0].target_host, "host1");
    assert_eq!(rows[0].status, CommandStatus::Denied);
    assert_eq!(rows[0].exit_code, None);
    assert_eq!(rows[0].decision_id, None);
    assert!(harness.logs.decisions().is_empty());
}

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
async fn forbidden_ldanger_refuses_immediately_without_creating_a_request() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["rm"]);
    let harness = harness(config);
    let body = request_body("rm -rf /", "host1", "agent");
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
async fn outside_write_list_refused_even_with_nearby_grant() {
    // A write-list refusal must not be unlocked by a grant for a nearby family —
    // the matrix rejects before the grant is consulted.
    let pair = keypair();
    let config = config_for_pinned("agent1", &pair.public, &["host1"], &["docker restart"]);
    let harness = harness(config);
    harness
        .grants
        .put(
            &Grant {
                agent: "agent1".into(),
                family: "docker stop".into(),
                target_host: "host1".into(),
            },
            std::time::Duration::from_secs(3600),
        )
        .await
        .expect("grant");
    let body = request_body("systemctl stop nginx", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 6);
    assert!(
        harness.requests.requests().is_empty(),
        "no request for a write-list-refusing command"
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
        async fn list(&self) -> Result<Vec<(Grant, Duration)>, CoreError> {
            Err(CoreError::GrantStore("injected failure".into()))
        }
        async fn revoke(
            &self,
            _agent: &str,
            _family: &str,
            _target_host: &str,
        ) -> Result<bool, CoreError> {
            Err(CoreError::GrantStore("injected failure".into()))
        }
    }

    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["cat"]);
    let harness = harness_with_grants(config, Arc::new(FailingGrantStore));
    let body = request_body("cat /etc/passwd", "host1", "agent");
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
async fn forbidden_pattern_is_refused_before_approval_and_journaled_denied() {
    // A registered key authorizes nothing past the forbidden patterns: the
    // refusal is definitive, so no approval request is ever created.
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["df"]);
    let harness = harness(config);
    let body = request_body("rm -rf /", "host1", "agent");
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
    assert_eq!(rows[0].level, domain::model::Level::LDanger);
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

#[tokio::test]
async fn host_pin_matches_full_strings_only() {
    let pair = keypair();
    // allowed on host1:2222, pinned only on "host1" — a partial match must not
    // bind the signer to host1's key for a different target string
    let mut config = config_for("agent1", &pair.public, &["host1:2222"], &["docker restart"]);
    config.hosts.push(domain::config::HostConfig {
        host: "host1".into(),
        host_key: "ssh-ed25519 AAAA_PINNED host1".into(),
    });
    let harness = harness(config);
    harness
        .grants
        .put(
            &Grant {
                agent: "agent1".into(),
                family: "docker restart".into(),
                target_host: "host1:2222".into(),
            },
            std::time::Duration::from_secs(3600),
        )
        .await
        .expect("grant");
    // the grant covers "host1:2222" exactly — honored — but the pin in
    // config is "host1": the signer must bind to the exact target's key.
    // A different string must not fall back to another host's pin.
    let body = request_body("docker restart nginx", "host1:2222", "agent");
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
async fn stale_request_journals_expired_and_repends_fresh() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["cat"]);
    let clock = Arc::new(MemoryClock::default());
    let harness = harness_with_clock(config, clock.clone());
    let body = request_body("cat /etc/passwd", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (_, first) = post(&harness, &body, Some(&sig)).await;
    assert_eq!(first["code_retour"], 7);

    clock.advance(Duration::from_secs(301));
    let (_, second) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(second["statut"], "pending");
    assert_eq!(second["code_retour"], 7);
    // the old request is gone; the fresh one carries the same scope
    let requests = harness.requests.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].family, "cat");
    assert_eq!(requests[0].command_raw, "cat /etc/passwd");
    // the stale request is journaled as expired — for the OLD scope
    let decisions = harness.logs.decisions();
    assert_eq!(decisions.len(), 1, "one decision row");
    assert_eq!(decisions[0].outcome, DecisionOutcome::Expired);
    assert_eq!(decisions[0].decided_by, "timeout");
    assert_eq!(decisions[0].reason, None);
    assert_eq!(decisions[0].agent, "agent1");
    assert_eq!(decisions[0].family, "cat");
    assert_eq!(decisions[0].target_host, "host1");
    assert_eq!(decisions[0].level, domain::model::Level::LReview);
    // both submissions are journaled as pending
    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.status == CommandStatus::Pending));
}

/// Store whose request delete always fails — the stale resubmit must not
/// silently kill the mapping of a request that is still open.
struct FailingDeleteApproval {
    inner: Arc<MemoryApprovalStore>,
}

#[async_trait::async_trait]
impl ApprovalStore for FailingDeleteApproval {
    async fn create(
        &self,
        request: &domain::model::ApprovalRequest,
        ttl: Duration,
    ) -> Result<bool, CoreError> {
        self.inner.create(request, ttl).await
    }
    async fn get(
        &self,
        agent: &str,
        family: &str,
        target_host: &str,
    ) -> Result<Option<(domain::model::ApprovalRequest, bool)>, CoreError> {
        self.inner.get(agent, family, target_host).await
    }
    async fn delete(
        &self,
        _agent: &str,
        _family: &str,
        _target_host: &str,
    ) -> Result<(), CoreError> {
        Err(CoreError::RequestStore("redis down".into()))
    }
    async fn mapping_create(
        &self,
        id: &str,
        agent: &str,
        family: &str,
        target_host: &str,
    ) -> Result<bool, CoreError> {
        self.inner
            .mapping_create(id, agent, family, target_host)
            .await
    }
    async fn mapping_get(&self, id: &str) -> Result<Option<(String, String, String)>, CoreError> {
        self.inner.mapping_get(id).await
    }
    async fn list(&self) -> Result<Vec<(domain::model::ApprovalRequest, u64)>, CoreError> {
        self.inner.list().await
    }
    async fn mapping_delete(&self, id: &str) -> Result<(), CoreError> {
        self.inner.mapping_delete(id).await
    }
}

#[tokio::test]
async fn stale_resubmit_with_failing_delete_keeps_the_mapping() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["cat"]);
    let clock = Arc::new(MemoryClock::default());
    let mut harness = harness_with_clock(config, clock.clone());
    let body = request_body("cat /etc/passwd", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (_, first) = post(&harness, &body, Some(&sig)).await;
    assert_eq!(first["code_retour"], 7);
    let old_id = first["id"].as_str().expect("first id").to_string();

    clock.advance(Duration::from_secs(301));
    harness.state.requests = Arc::new(FailingDeleteApproval {
        inner: harness.requests.clone(),
    });
    let (_, second) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(second["statut"], "error");
    assert_eq!(second["code_retour"], 9);
    // the request could not be closed — its id must stay resolvable, the
    // mapping delete must NOT have run after the failed delete
    assert!(
        harness
            .requests
            .mapping_get(&old_id)
            .await
            .expect("get")
            .is_some(),
        "mapping survives a failed stale delete"
    );
}

#[tokio::test]
async fn host_key_change_journals_invalidation_and_repends_fresh() {
    let pair = keypair();
    let config = config_for_pinned("agent1", &pair.public, &["host1"], &["cat"]);
    let mut harness = harness(config);
    let body = request_body("cat /etc/passwd", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (_, first) = post(&harness, &body, Some(&sig)).await;
    assert_eq!(first["code_retour"], 7);
    let old_id = first["id"].as_str().expect("first id").to_string();

    // the rotation happens between the two submissions
    harness
        .state
        .config
        .hosts
        .iter_mut()
        .find(|h| h.host == "host1")
        .unwrap()
        .host_key = "ssh-ed25519 AAAA_NEW_KEY host1".into();

    let (_, second) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(second["statut"], "pending");
    assert_eq!(second["code_retour"], 7);
    // the invalidated request's id dies with it — a lingering mapping to this
    // scope must not resolve, the fresh request carries a fresh id
    assert_eq!(
        harness.requests.mapping_get(&old_id).await.expect("get"),
        None,
        "the old id is un-resolvable after resubmit"
    );
    let new_id = second["id"].as_str().expect("second id").to_string();
    assert_ne!(new_id, old_id, "a fresh request carries a fresh id");
    assert!(
        harness
            .requests
            .mapping_get(&new_id)
            .await
            .expect("get")
            .is_some(),
        "the fresh id resolves"
    );
    let decisions = harness.logs.decisions();
    assert_eq!(decisions.len(), 1, "one decision row");
    assert_eq!(decisions[0].outcome, DecisionOutcome::Denied);
    assert_eq!(decisions[0].decided_by, "invalidation");
    assert_eq!(decisions[0].reason, Some("host key changed".to_string()));
    assert_eq!(decisions[0].family, "cat");
    // the fresh request carries the new pin
    let requests = harness.requests.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].host_key, "ssh-ed25519 AAAA_NEW_KEY host1");
    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.status == CommandStatus::Pending));
}

#[tokio::test]
async fn grant_expired_at_submit_pends_approval_without_executing() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["docker restart"]);
    let clock = Arc::new(MemoryClock::default());
    let harness = harness_with_clock(config, clock.clone());
    harness
        .grants
        .put(
            &Grant {
                agent: "agent1".into(),
                family: "docker restart".into(),
                target_host: "host1".into(),
            },
            Duration::from_secs(2 * 60 * 60),
        )
        .await
        .expect("grant");
    clock.advance(Duration::from_secs(2 * 60 * 60 + 1));

    let body = request_body("docker restart nginx", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());
    let (_, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(json["statut"], "pending");
    assert_eq!(json["code_retour"], 7);
    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1, "one journaled row");
    assert_eq!(rows[0].status, CommandStatus::Pending, "no execution");
    assert!(harness.logs.decisions().is_empty());
    let requests = harness.requests.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].family, "docker restart");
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
    let sig = sign_status(&pair.key, body.as_bytes());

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
    let status_sig = sign_status(&pair.key, body.as_bytes());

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
    let status_sig = sign_status(&pair.key, body.as_bytes());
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
    let sig = sign_status(&pair.key, body.as_bytes());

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
    let status_sig = sign_status(&pair.key, body.as_bytes());
    let (_, json) = post_status(&harness, &body, Some(&status_sig)).await;
    assert_eq!(json["statut"], "granted");
    assert_eq!(harness.requests.mapping_get(&id).await.expect("get"), None);

    // after the grant lapses too, nothing re-resolves — declined, honestly
    clock.advance(Duration::from_secs(3601));
    let status_sig = sign_status(&pair.key, body.as_bytes());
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
    let sig = sign_status(&other.key, body.as_bytes());
    let (_, json) = post_status(&harness, &body, Some(&sig)).await;
    assert_eq!(json["statut"], "refused");

    // a captured /api/command body+signature must not replay onto /api/status
    let command_sig = sign(&pair.key, body.as_bytes());
    let (_, json) = post_status(&harness, &body, Some(&command_sig)).await;
    assert_eq!(json["statut"], "refused", "namespace mismatch is refused");

    // and the same body under STATUS_NAMESPACE works
    let status_sig = sign_status(&pair.key, body.as_bytes());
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

    let status_sig = sign_status(&pair.key, body.as_bytes());
    let (status, json) = post_status(&harness, &body, Some(&status_sig)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "granted", "grant outranks the open request");
    assert!(
        harness.logs.decisions().is_empty(),
        "/api/status is read-only — nothing journaled"
    );
}
