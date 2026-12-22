//! Round-2 flow against the in-process router: `POST /api/decision` resolves the
//! id gateway-side and runs the application's approve/deny — clients never touch
//! the stores. Each test signs real requests with a real generated key under
//! the DECISION_NAMESPACE.

use application::ports::{ApprovalStore, GrantStore};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use domain::config::GatewayConfig;
use domain::error::CoreError;
use domain::grant::DEFAULT_GRANT_TTL;
use domain::model::{ApprovalRequest, DecisionOutcome, Grant, Level};
use domain::request::REQUEST_TTL;
use gateway::api::AppState;
use gateway::auth::{parse_registered_keys, AUTH_NAMESPACE, DECISION_NAMESPACE, STATUS_NAMESPACE};
use gateway::http_server::router;
use memory::{
    MemoryApprovalStore, MemoryClock, MemoryCredsProvider, MemoryGrantStore, MemoryLogStore,
    MemorySessionStore, MemorySignerClient, MemoryTargetExecutor, MemoryUserStore,
};
use rand_core::OsRng;
use serde_json::Value;
use ssh_key::{Algorithm, HashAlg, PrivateKey};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tower::ServiceExt;

const OPERATOR_TOKEN: &str = "test-operator-token";

fn keypair() -> (PrivateKey, String) {
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).expect("keygen");
    let public = key.public_key().to_openssh().expect("openssh");
    (key, public)
}

fn sign_ns(key: &PrivateKey, body: &[u8], namespace: &str) -> String {
    let sig = key.sign(namespace, HashAlg::Sha256, body).expect("sign");
    BASE64.encode(sig.to_pem(ssh_key::LineEnding::LF).expect("pem"))
}

fn token_file() -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "agentgate-test-operator-token-{}-{nanos}-{seq}.txt",
        std::process::id()
    ));
    std::fs::write(&path, format!("{OPERATOR_TOKEN}\n")).expect("write operator token");
    path
}

fn config_for(name: &str, public: &str, pinned: bool) -> GatewayConfig {
    let hosts = if pinned {
        r#"
[[hosts]]
host = "host1"
host_key = "ssh-ed25519 AAAA_PINNED host1"
"#
    } else {
        ""
    };
    let token_path = token_file();
    let toml = format!(
        r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
operator_name = "operatorA"
operator_token_file = "{token}"

[[agents]]
name = "{name}"
public_key = "{public}"
allowed_hosts = ["host1"]
allowed_families = ["docker restart"]
{hosts}"#,
        token = token_path.display()
    );
    GatewayConfig::from_toml(&toml).expect("config must parse")
}

struct Harness {
    state: AppState,
    logs: Arc<MemoryLogStore>,
    grants: Arc<dyn GrantStore>,
    requests: Arc<MemoryApprovalStore>,
    token_path: PathBuf,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.token_path);
    }
}

fn harness_with_clock(config: GatewayConfig, clock: Arc<MemoryClock>) -> Harness {
    let keys = parse_registered_keys(&config).expect("keys must parse");
    let token_path = config
        .operator_token_file
        .clone()
        .expect("test config carries a token file");
    let logs = Arc::new(MemoryLogStore::default());
    let grants: Arc<dyn GrantStore> = Arc::new(MemoryGrantStore::with_clock(clock.clone()));
    let requests = Arc::new(MemoryApprovalStore::with_clock(clock));
    let state = AppState {
        config,
        keys,
        creds: Arc::new(MemoryCredsProvider),
        targets: Arc::new(MemoryTargetExecutor),
        logs: logs.clone(),
        grants: grants.clone(),
        requests: requests.clone(),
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
        grants,
        requests,
        token_path,
    }
}

async fn post_json(
    harness: &Harness,
    uri: &str,
    body: &str,
    signature: Option<&str>,
    operator_token: Option<&str>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(sig) = signature {
        builder = builder.header("X-Agent-Signature", sig);
    }
    if let Some(token) = operator_token {
        builder = builder.header("X-Operator-Token", token);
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
    let json: Value = serde_json::from_slice(&bytes).unwrap();
    (status, json)
}

fn post_decision<'a>(
    harness: &'a Harness,
    body: &'a str,
    signature: Option<&'a str>,
) -> impl std::future::Future<Output = (StatusCode, Value)> + 'a {
    post_json(
        harness,
        "/api/decision",
        body,
        signature,
        Some(OPERATOR_TOKEN),
    )
}

fn current_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn decision_body(id: &str, decision: &str, decided_by: &str, reason: Option<&str>) -> String {
    let reason = match reason {
        Some(r) => format!(",\"reason\":\"{r}\""),
        None => String::new(),
    };
    format!(
        "{{\"id\":\"{id}\",\"decision\":\"{decision}\",\"decided_by\":\"{decided_by}\"{reason},\"ts\":{}}}",
        current_ts()
    )
}

/// Submit an LDanger command and return the open request's id.
async fn open_request(harness: &Harness, pair: &(PrivateKey, String)) -> String {
    let body = format!(
        "{{\"command\":\"docker restart nginx\",\"host\":\"host1\",\"user\":\"agent\",\"ts\":{}}}",
        current_ts()
    );
    let sig = sign_ns(&pair.0, body.as_bytes(), AUTH_NAMESPACE);
    let (_, json) = post_json(harness, "/api/command", &body, Some(&sig), None).await;
    assert_eq!(json["statut"], "pending", "{json}");
    json["id"]
        .as_str()
        .expect("pending carries an id")
        .to_string()
}

#[tokio::test]
async fn unknown_id_resolves_to_nothing_and_is_refused() {
    let pair = keypair();
    let harness = harness_with_clock(
        config_for("agent1", &pair.1, true),
        Arc::new(MemoryClock::default()),
    );
    let body = decision_body("dead-beef", "approve", "operatorA", None);
    let sig = sign_ns(&pair.0, body.as_bytes(), DECISION_NAMESPACE);

    let (status, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 6);
    assert_eq!(json["raison"], "unknown request id — no open request");
    assert!(harness.logs.decisions().is_empty(), "nothing journaled");
}

#[tokio::test]
async fn approve_resolves_scope_places_grant_and_closes_request_and_mapping() {
    let pair = keypair();
    let harness = harness_with_clock(
        config_for("agent1", &pair.1, true),
        Arc::new(MemoryClock::default()),
    );
    let id = open_request(&harness, &pair).await;

    let body = decision_body(&id, "approve", "operatorA", None);
    let sig = sign_ns(&pair.0, body.as_bytes(), DECISION_NAMESPACE);
    let (status, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "granted");
    assert_eq!(json["code_retour"], 0);
    assert!(json.get("raison").is_none(), "no raison on success: {json}");

    let ttl = harness
        .grants
        .check("agent1", "docker restart", "host1")
        .await
        .expect("grant check")
        .expect("grant placed on the resolved scope");
    assert!(ttl <= DEFAULT_GRANT_TTL, "5 min TTL: {ttl:?}");

    let decisions = harness.logs.decisions();
    assert_eq!(decisions.len(), 1, "one decision row");
    assert_eq!(decisions[0].outcome, DecisionOutcome::Approved);
    assert_eq!(decisions[0].decided_by, "operatorA");

    assert!(harness
        .requests
        .get("agent1", "docker restart", "host1")
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        harness.requests.mapping_get(&id).await.unwrap(),
        None,
        "the id is dead — no double approval"
    );
}

#[tokio::test]
async fn stale_answer_answers_expired_and_deletes_request_and_mapping() {
    let pair = keypair();
    let clock = Arc::new(MemoryClock::default());
    let harness = harness_with_clock(config_for("agent1", &pair.1, true), clock.clone());
    let id = open_request(&harness, &pair).await;
    clock.advance(Duration::from_secs(301));

    let body = decision_body(&id, "approve", "operatorA", None);
    let sig = sign_ns(&pair.0, body.as_bytes(), DECISION_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(json["statut"], "expired");
    assert_eq!(json["code_retour"], 6);
    assert_eq!(json["raison"], "request expired — resubmit the command");
    assert!(
        harness
            .grants
            .check("agent1", "docker restart", "host1")
            .await
            .unwrap()
            .is_none(),
        "no grant on a stale request"
    );
    let decisions = harness.logs.decisions();
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].outcome, DecisionOutcome::Expired);
    assert_eq!(decisions[0].decided_by, "timeout");
    assert!(harness
        .requests
        .get("agent1", "docker restart", "host1")
        .await
        .unwrap()
        .is_none());
    assert_eq!(harness.requests.mapping_get(&id).await.unwrap(), None);
}

#[tokio::test]
async fn host_key_change_answers_expired_and_journals_invalidation() {
    let pair = keypair();
    let clock = Arc::new(MemoryClock::default());
    let mut harness = harness_with_clock(config_for("agent1", &pair.1, true), clock);
    let id = open_request(&harness, &pair).await;

    harness
        .state
        .config
        .hosts
        .iter_mut()
        .find(|h| h.host == "host1")
        .unwrap()
        .host_key = "ssh-ed25519 AAAA_NEW host1".into();

    let body = decision_body(&id, "approve", "operatorA", None);
    let sig = sign_ns(&pair.0, body.as_bytes(), DECISION_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(json["statut"], "expired");
    assert_eq!(
        json["raison"],
        "host key changed since the request — re-approve"
    );
    let decisions = harness.logs.decisions();
    assert_eq!(decisions[0].outcome, DecisionOutcome::Denied);
    assert_eq!(decisions[0].decided_by, "invalidation");
}

#[tokio::test]
async fn deny_journals_denied_with_motif_and_closes_request_and_mapping() {
    let pair = keypair();
    let harness = harness_with_clock(
        config_for("agent1", &pair.1, true),
        Arc::new(MemoryClock::default()),
    );
    let id = open_request(&harness, &pair).await;

    let body = decision_body(&id, "deny", "operatorA", Some("out of policy"));
    let sig = sign_ns(&pair.0, body.as_bytes(), DECISION_NAMESPACE);
    let (status, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "denied");
    assert_eq!(json["raison"], "out of policy");
    assert_eq!(json["code_retour"], 0);

    let decisions = harness.logs.decisions();
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].outcome, DecisionOutcome::Denied);
    assert_eq!(decisions[0].decided_by, "operatorA");
    assert_eq!(decisions[0].reason, Some("out of policy".to_string()));
    assert!(harness
        .requests
        .get("agent1", "docker restart", "host1")
        .await
        .unwrap()
        .is_none());
    assert_eq!(harness.requests.mapping_get(&id).await.unwrap(), None);
}

#[tokio::test]
async fn deny_without_reason_is_refused() {
    let pair = keypair();
    let harness = harness_with_clock(
        config_for("agent1", &pair.1, true),
        Arc::new(MemoryClock::default()),
    );
    let id = open_request(&harness, &pair).await;

    let body = decision_body(&id, "deny", "operatorA", None);
    let sig = sign_ns(&pair.0, body.as_bytes(), DECISION_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(json["statut"], "refused");
    assert_eq!(json["raison"], "deny requires a reason");
    assert_eq!(json["code_retour"], 6);
    assert!(harness.logs.decisions().is_empty(), "nothing journaled");
}

#[tokio::test]
async fn approve_refused_when_the_open_request_is_already_gone() {
    let pair = keypair();
    let harness = harness_with_clock(
        config_for("agent1", &pair.1, true),
        Arc::new(MemoryClock::default()),
    );
    let id = open_request(&harness, &pair).await;
    // the request dies but the mapping lingers (store race) — refuse honestly
    harness
        .requests
        .delete("agent1", "docker restart", "host1")
        .await
        .expect("delete");

    let body = decision_body(&id, "approve", "operatorA", None);
    let sig = sign_ns(&pair.0, body.as_bytes(), DECISION_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(json["statut"], "refused");
    assert_eq!(json["raison"], "no open request");
    assert_eq!(json["code_retour"], 6);
}

#[tokio::test]
async fn unpinned_host_is_refused_before_any_grant() {
    let pair = keypair();
    // host1 allowed but never pinned — /api/command opens the ask with an
    // empty host_key, the decision must refuse at the pin check, fail-closed
    let harness = harness_with_clock(
        config_for("agent1", &pair.1, false),
        Arc::new(MemoryClock::default()),
    );
    let id = open_request(&harness, &pair).await;

    let body = decision_body(&id, "approve", "operatorA", None);
    let sig = sign_ns(&pair.0, body.as_bytes(), DECISION_NAMESPACE);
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
        config_for("agent1", &pair.1, true),
        Arc::new(MemoryClock::default()),
    );
    let id = open_request(&harness, &pair).await;

    // wrong namespace — a /api/command or /api/status capture must not decide
    let body = decision_body(&id, "approve", "operatorA", None);
    let auth_sig = sign_ns(&pair.0, body.as_bytes(), AUTH_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&auth_sig)).await;
    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 6);
    let status_sig = sign_ns(&pair.0, body.as_bytes(), STATUS_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&status_sig)).await;
    assert_eq!(json["statut"], "refused");

    // wrong key — an unregistered signer cannot decide
    let (other_key, _) = keypair();
    let other_sig = sign_ns(&other_key, body.as_bytes(), DECISION_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&other_sig)).await;
    assert_eq!(json["statut"], "refused");

    // stale ts — outside the freshness window
    let stale = format!(
        "{{\"id\":\"{id}\",\"decision\":\"approve\",\"decided_by\":\"operatorA\",\"ts\":{}}}",
        current_ts() - 600
    );
    let stale_sig = sign_ns(&pair.0, stale.as_bytes(), DECISION_NAMESPACE);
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
        config_for("agent1", &pair.1, true),
        Arc::new(MemoryClock::default()),
    );
    let body = r#"{"id":"a7f2-9c3d"}"#; // missing decision/decided_by/ts
    let sig = sign_ns(&pair.0, body.as_bytes(), DECISION_NAMESPACE);

    let (status, json) = post_decision(&harness, body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 6);
}

#[tokio::test]
async fn unknown_decision_value_fails_closed() {
    let pair = keypair();
    let harness = harness_with_clock(
        config_for("agent1", &pair.1, true),
        Arc::new(MemoryClock::default()),
    );
    let id = open_request(&harness, &pair).await;

    let body = decision_body(&id, "maybe", "operatorA", None);
    let sig = sign_ns(&pair.0, body.as_bytes(), DECISION_NAMESPACE);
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
        config_for("agent1", &pair.1, true),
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
    let sig = sign_ns(&pair.0, body.as_bytes(), DECISION_NAMESPACE);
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
async fn empty_decided_by_claim_is_overridden_by_operator_identity() {
    let pair = keypair();
    let harness = harness_with_clock(
        config_for("agent1", &pair.1, true),
        Arc::new(MemoryClock::default()),
    );
    let id = open_request(&harness, &pair).await;

    let body = decision_body(&id, "approve", "", None);
    let sig = sign_ns(&pair.0, body.as_bytes(), DECISION_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(json["statut"], "granted");
    assert_eq!(harness.logs.decisions()[0].decided_by, "operatorA");
}

#[tokio::test]
async fn body_decided_by_cannot_impersonate_another_operator() {
    let pair = keypair();
    let harness = harness_with_clock(
        config_for("agent1", &pair.1, true),
        Arc::new(MemoryClock::default()),
    );
    let id = open_request(&harness, &pair).await;

    let body = decision_body(&id, "approve", "mallory", None);
    let sig = sign_ns(&pair.0, body.as_bytes(), DECISION_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(json["statut"], "granted");
    let decisions = harness.logs.decisions();
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].decided_by, "operatorA");
}

#[tokio::test]
async fn missing_operator_token_header_is_refused() {
    let pair = keypair();
    let harness = harness_with_clock(
        config_for("agent1", &pair.1, true),
        Arc::new(MemoryClock::default()),
    );
    let id = open_request(&harness, &pair).await;

    let body = decision_body(&id, "approve", "operatorA", None);
    let sig = sign_ns(&pair.0, body.as_bytes(), DECISION_NAMESPACE);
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
        config_for("agent1", &pair.1, true),
        Arc::new(MemoryClock::default()),
    );
    let id = open_request(&harness, &pair).await;

    let body = decision_body(&id, "approve", "operatorA", None);
    let sig = sign_ns(&pair.0, body.as_bytes(), DECISION_NAMESPACE);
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
        config_for("agent1", &pair.1, true),
        Arc::new(MemoryClock::default()),
    );
    harness.state.config.operator_token_file = None;
    let id = open_request(&harness, &pair).await;

    let body = decision_body(&id, "approve", "operatorA", None);
    let sig = sign_ns(&pair.0, body.as_bytes(), DECISION_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(json["statut"], "refused");
    assert_eq!(json["raison"], "operator authentication not configured");
    assert_eq!(json["code_retour"], 6);
    assert!(harness.logs.decisions().is_empty(), "nothing journaled");
    assert!(harness.requests.mapping_get(&id).await.unwrap().is_some());
}

#[tokio::test]
async fn deny_with_blank_reason_is_refused_like_no_reason() {
    let pair = keypair();
    let harness = harness_with_clock(
        config_for("agent1", &pair.1, true),
        Arc::new(MemoryClock::default()),
    );
    let id = open_request(&harness, &pair).await;

    // reason present but blank — the fail-closed gate holds, same message
    let body = decision_body(&id, "deny", "operatorA", Some(""));
    let sig = sign_ns(&pair.0, body.as_bytes(), DECISION_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(json["statut"], "refused");
    assert_eq!(json["raison"], "deny requires a reason");
    assert_eq!(json["code_retour"], 6);
    assert!(harness.logs.decisions().is_empty(), "nothing journaled");
}

/// A backend store failure on approve is refused with code 9 — nothing placed.
#[tokio::test]
async fn store_failure_on_approve_is_refused_with_code_nine_and_places_nothing() {
    struct FailingGrantStore;
    #[async_trait::async_trait]
    impl GrantStore for FailingGrantStore {
        async fn put(&self, _grant: &Grant, _ttl: Duration) -> Result<(), CoreError> {
            Err(CoreError::GrantStore("redis down".into()))
        }
        async fn check(
            &self,
            _agent: &str,
            _family: &str,
            _target_host: &str,
        ) -> Result<Option<Duration>, CoreError> {
            Ok(None)
        }
        async fn list(&self) -> Result<Vec<(Grant, Duration)>, CoreError> {
            Ok(Vec::new())
        }
        async fn revoke(
            &self,
            _agent: &str,
            _family: &str,
            _target_host: &str,
        ) -> Result<bool, CoreError> {
            Ok(false)
        }
    }

    let pair = keypair();
    let mut harness = harness_with_clock(
        config_for("agent1", &pair.1, true),
        Arc::new(MemoryClock::default()),
    );
    let id = open_request(&harness, &pair).await;
    // swap in a grant store that cannot place — the decision must refuse, honestly
    harness.state.grants = Arc::new(FailingGrantStore);

    let body = decision_body(&id, "approve", "operatorA", None);
    let sig = sign_ns(&pair.0, body.as_bytes(), DECISION_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 9);
    assert!(
        harness.logs.decisions().is_empty(),
        "nothing journaled — the grant was never placed"
    );
}
