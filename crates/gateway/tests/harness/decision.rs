use application::ports::GrantStore;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use domain::config::GatewayConfig;
use gateway::api::AppState;
use gateway::auth::{parse_registered_keys, AUTH_NAMESPACE};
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
use std::time::{SystemTime, UNIX_EPOCH};
use tower::ServiceExt;

const OPERATOR_TOKEN: &str = "test-operator-token";

pub(crate) fn keypair() -> (PrivateKey, String) {
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).expect("keygen");
    let public = key.public_key().to_openssh().expect("openssh");
    (key, public)
}

pub(crate) fn sign_ns(key: &PrivateKey, body: &[u8], namespace: &str) -> String {
    let sig = key.sign(namespace, HashAlg::Sha256, body).expect("sign");
    BASE64.encode(sig.to_pem(ssh_key::LineEnding::LF).expect("pem"))
}

pub(crate) fn token_file() -> PathBuf {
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

pub(crate) fn config_for(name: &str, public: &str, pinned: bool) -> GatewayConfig {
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

pub(crate) struct Harness {
    pub(crate) state: AppState,
    pub(crate) logs: Arc<MemoryLogStore>,
    pub(crate) grants: Arc<dyn GrantStore>,
    pub(crate) requests: Arc<MemoryApprovalStore>,
    pub(crate) token_path: PathBuf,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.token_path);
    }
}

pub(crate) fn harness_with_clock(config: GatewayConfig, clock: Arc<MemoryClock>) -> Harness {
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

pub(crate) async fn post_json(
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

pub(crate) fn post_decision<'a>(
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

pub(crate) fn current_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub(crate) fn decision_body(
    id: &str,
    decision: &str,
    decided_by: &str,
    reason: Option<&str>,
) -> String {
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
pub(crate) async fn open_request(harness: &Harness, pair: &(PrivateKey, String)) -> String {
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
