use super::{base_toml, current_ts, send, sign_ns};
use application::ports::GrantStore;
use axum::http::{Method, StatusCode};
use domain::config::GatewayConfig;
use gateway::api::AppState;
use gateway::auth::{parse_registered_keys, AUTH_NAMESPACE};
use memory::{
    MemoryApprovalStore, MemoryClock, MemoryCredsProvider, MemoryGrantStore, MemoryLogStore,
    MemorySessionStore, MemorySignerClient, MemoryTargetExecutor, MemoryUserStore,
};
use rand_core::OsRng;
use serde_json::Value;
use ssh_key::{Algorithm, PrivateKey};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const OPERATOR_TOKEN: &str = "test-operator-token";

pub(crate) fn keypair() -> (PrivateKey, String) {
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).expect("keygen");
    let public = key.public_key().to_openssh().expect("openssh");
    (key, public)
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
        r#"{base}operator_name = "operatorA"
operator_token_file = "{token}"

[[agents]]
name = "{name}"
public_key = "{public}"
allowed_hosts = ["host1"]
allowed_families = ["docker restart"]
{hosts}"#,
        base = base_toml("127.0.0.1:5432"),
        token = token_path.display()
    );
    GatewayConfig::from_toml(&toml).expect("config must parse")
}

pub(crate) struct Harness {
    pub(crate) state: AppState,
    pub(crate) logs: Arc<MemoryLogStore>,
    pub(crate) grants: Arc<dyn GrantStore>,
    pub(crate) requests: Arc<MemoryApprovalStore>,
    token_path: PathBuf,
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
    let mut headers: Vec<(&str, &str)> = Vec::new();
    if let Some(sig) = signature {
        headers.push(("X-Agent-Signature", sig));
    }
    if let Some(token) = operator_token {
        headers.push(("X-Operator-Token", token));
    }
    let (status, _, bytes) = send(&harness.state, Method::POST, uri, Some(body), &headers).await;
    (status, serde_json::from_slice(&bytes).unwrap())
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
