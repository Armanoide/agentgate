use super::{base_toml, current_ts, send};
use application::ports::GrantStore;
use axum::http::{Method, StatusCode};
use domain::config::GatewayConfig;
use gateway::api::AppState;
use gateway::auth::parse_registered_keys;
use memory::{
    Clock, MemoryApprovalStore, MemoryCredsProvider, MemoryGrantStore, MemoryLogStore,
    MemorySessionStore, MemorySignerClient, MemoryTargetExecutor, MemoryUserStore, SystemClock,
};
use std::sync::Arc;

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
        r#"{base}# These flow cases exercise the family matrix — enforcement is off by default.
enforce_allowed_families = true

[[agents]]
name = "{name}"
public_key = "{public}"
allowed_hosts = [{hosts}]
allowed_families = [{families}]
"#,
        base = base_toml("127.0.0.1:5432")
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
    let mut toml = base_toml("127.0.0.1:5432");
    toml.push_str("enforce_allowed_families = true\n");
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

async fn post_to(
    harness: &Harness,
    uri: &str,
    body: &str,
    signature: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let headers: Vec<(&str, &str)> = signature
        .map(|sig| ("X-Agent-Signature", sig))
        .into_iter()
        .collect();
    let (status, _, bytes) = send(&harness.state, Method::POST, uri, Some(body), &headers).await;
    (status, serde_json::from_slice(&bytes).unwrap())
}

pub(crate) async fn post(
    harness: &Harness,
    body: &str,
    signature: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    post_to(harness, "/api/command", body, signature).await
}

pub(crate) async fn post_status(
    harness: &Harness,
    body: &str,
    signature: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    post_to(harness, "/api/status", body, signature).await
}

pub(crate) fn request_body(command: &str, host: &str, user: &str) -> String {
    request_body_with_ts(command, host, user, current_ts())
}

pub(crate) fn request_body_with_ts(command: &str, host: &str, user: &str, ts: u64) -> String {
    format!("{{\"command\":\"{command}\",\"host\":\"{host}\",\"user\":\"{user}\",\"ts\":{ts}}}")
}
