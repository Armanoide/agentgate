use application::ports::GrantStore;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use domain::config::GatewayConfig;
use gateway::api::AppState;
use gateway::auth::{parse_registered_keys, STATUS_NAMESPACE};
use gateway::http_server::router;
use memory::{
    Clock, MemoryApprovalStore, MemoryCredsProvider, MemoryGrantStore, MemoryLogStore,
    MemorySessionStore, MemorySignerClient, MemoryTargetExecutor, MemoryUserStore, SystemClock,
};
use ssh_key::{HashAlg, PrivateKey};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tower::ServiceExt;

/// `/api/status` carries its own namespace — a `/api/command` capture must not replay.
pub(crate) fn sign_status(key: &PrivateKey, body: &[u8]) -> String {
    let sig = key
        .sign(STATUS_NAMESPACE, HashAlg::Sha256, body)
        .expect("sign");
    BASE64.encode(sig.to_pem(ssh_key::LineEnding::LF).expect("pem"))
}

pub(crate) fn config_for(
    name: &str,
    public: &str,
    hosts: &[&str],
    families: &[&str],
) -> GatewayConfig {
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
pub(crate) fn config_for_pinned(
    name: &str,
    public: &str,
    hosts: &[&str],
    families: &[&str],
) -> GatewayConfig {
    let mut config = config_for(name, public, hosts, families);
    config.hosts.push(domain::config::HostConfig {
        host: "host1".into(),
        host_key: "ssh-ed25519 AAAA_PINNED host1".into(),
    });
    config
}

/// Config registering several agents, all authorized on host1 for `df`.
pub(crate) fn config_with_agents(agents: &[(&str, &str)]) -> GatewayConfig {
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

pub(crate) struct Harness {
    pub(crate) state: AppState,
    pub(crate) logs: Arc<MemoryLogStore>,
    pub(crate) grants: Arc<dyn GrantStore>,
    pub(crate) requests: Arc<MemoryApprovalStore>,
}

pub(crate) fn harness(config: GatewayConfig) -> Harness {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    harness_with_clock(config, clock)
}

/// Harness with an injected clock — expiry tests advance it instead of sleeping.
pub(crate) fn harness_with_clock(config: GatewayConfig, clock: Arc<dyn Clock>) -> Harness {
    harness_with_stores(
        config,
        Arc::new(MemoryGrantStore::with_clock(clock.clone())),
        Arc::new(MemoryApprovalStore::with_clock(clock)),
    )
}

pub(crate) fn harness_with_grants(config: GatewayConfig, grants: Arc<dyn GrantStore>) -> Harness {
    harness_with_stores(config, grants, Arc::new(MemoryApprovalStore::default()))
}

pub(crate) fn harness_with_stores(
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

pub(crate) async fn post(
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

pub(crate) async fn post_status(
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

pub(crate) fn request_body(command: &str, host: &str, user: &str) -> String {
    request_body_with_ts(command, host, user, current_ts())
}

pub(crate) fn request_body_with_ts(command: &str, host: &str, user: &str, ts: u64) -> String {
    format!("{{\"command\":\"{command}\",\"host\":\"{host}\",\"user\":\"{user}\",\"ts\":{ts}}}")
}

pub(crate) fn current_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
