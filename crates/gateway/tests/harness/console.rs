use super::{base_toml, send};
use application::ports::ApprovalStore;
use axum::http::{header, Method, StatusCode};
use domain::config::GatewayConfig;
use domain::model::ApprovalRequest;
use gateway::api::AppState;
use memory::{
    MemoryApprovalStore, MemoryClock, MemoryCredsProvider, MemoryGrantStore, MemoryLogStore,
    MemorySessionStore, MemorySignerClient, MemoryTargetExecutor, MemoryUserStore,
};
use std::sync::Arc;

fn state_from_config(config: GatewayConfig) -> AppState {
    AppState {
        config,
        keys: Vec::new(),
        creds: Arc::new(MemoryCredsProvider),
        targets: Arc::new(MemoryTargetExecutor),
        logs: Arc::new(MemoryLogStore::default()),
        grants: Arc::new(MemoryGrantStore::default()),
        requests: Arc::new(MemoryApprovalStore::default()),
        signer: Arc::new(MemorySignerClient),
        users: Arc::new(MemoryUserStore::default()),
        sessions: Arc::new(MemorySessionStore::default()),
        queue_tx: tokio::sync::broadcast::channel(16).0,
        login_limiter: Arc::new(Default::default()),
        chain_cache: Arc::new(Default::default()),
    }
}

pub(crate) fn state() -> AppState {
    let config = GatewayConfig::from_toml(&base_toml("127.0.0.1:5432")).expect("config must parse");
    state_from_config(config)
}

/// State with two registered agents for the `/agents` console_admin tests.
pub(crate) fn state_with_agents() -> AppState {
    let config = GatewayConfig::from_toml(&format!(
        r#"{base}[[agents]]
name = "agent1"
public_key = "ssh-ed25519 AAAA_FAKE_KEY_SUFFIXED agent1"
allowed_hosts = ["host1"]
allowed_families = ["df"]

[[agents]]
name = "agent2"
public_key = "ssh-ed25519 AAAA_FAKE_KEY_SUFFIXED agent2"
allowed_hosts = ["host1"]
allowed_families = ["df"]
"#,
        base = base_toml("127.0.0.1:5432")
    ))
    .expect("config must parse");
    state_from_config(config)
}

/// One request through the router; returns status, JSON body and Set-Cookie.
pub(crate) async fn call(
    state: &AppState,
    method: Method,
    uri: &str,
    body: Option<&str>,
    cookie: Option<&str>,
) -> (StatusCode, serde_json::Value, Option<String>) {
    let headers: Vec<(&str, &str)> = cookie
        .map(|cookie| (header::COOKIE.as_str(), cookie))
        .into_iter()
        .collect();
    let (status, response_headers, bytes) = send(state, method, uri, body, &headers).await;
    let set_cookie = response_headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap_or_default().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json, Some(set_cookie))
}

/// The cookie header value carried from a successful login/signup: the raw
/// pair only — attributes belong to the browser, not to the echo header.
pub(crate) fn cookie_from(set_cookie: &str) -> String {
    set_cookie
        .split(';')
        .next()
        .expect("cookie pair")
        .trim()
        .to_string()
}

/// State with host1 pinned and a controllable clock on the approval store —
/// approve/deny need the pin, expiry tests need the clock; the log store is
/// returned concrete so tests can read the journal back.
pub(crate) fn queue_state() -> (
    AppState,
    Arc<MemoryApprovalStore>,
    Arc<MemoryClock>,
    Arc<MemoryLogStore>,
) {
    let config = GatewayConfig::from_toml(&format!(
        r#"{base}[[hosts]]
host = "host1"
host_key = "ssh-ed25519 AAAA_PINNED host1"
"#,
        base = base_toml("127.0.0.1:5432")
    ))
    .expect("config must parse");
    let clock = Arc::new(MemoryClock::default());
    let requests = Arc::new(MemoryApprovalStore::with_clock(clock.clone()));
    let logs = Arc::new(MemoryLogStore::default());
    let state = AppState {
        config,
        keys: Vec::new(),
        creds: Arc::new(MemoryCredsProvider),
        targets: Arc::new(MemoryTargetExecutor),
        logs: logs.clone(),
        grants: Arc::new(MemoryGrantStore::default()),
        requests: requests.clone(),
        signer: Arc::new(MemorySignerClient),
        users: Arc::new(MemoryUserStore::default()),
        sessions: Arc::new(MemorySessionStore::default()),
        queue_tx: tokio::sync::broadcast::channel(16).0,
        login_limiter: Arc::new(Default::default()),
        chain_cache: Arc::new(Default::default()),
    };
    (state, requests, clock, logs)
}

/// Open request + its id mapping, exactly as `open_pending` does.
pub(crate) async fn inject(
    requests: &MemoryApprovalStore,
    id: &str,
    ttl: std::time::Duration,
) -> ApprovalRequest {
    let request = ApprovalRequest {
        id: Some(id.into()),
        agent: "agent1".into(),
        target_host: "host1".into(),
        family: "docker restart".into(),
        level: domain::model::Level::LDanger,
        command_raw: "docker restart nginx".into(),
        host_key: "ssh-ed25519 AAAA_PINNED host1".into(),
        created_at: Some(1_700_000_000),
    };
    assert!(requests.create(&request, ttl).await.expect("create"));
    assert!(requests
        .mapping_create(id, "agent1", "docker restart", "host1")
        .await
        .expect("mapping"));
    request
}

/// Signup and return the session cookie pair.
pub(crate) async fn login_cookie(state: &AppState) -> String {
    let (_, _, set_cookie) = call(
        state,
        Method::POST,
        "/api/console/signup",
        Some(r#"{"username":"operator","password":"hunter42-pass"}"#),
        None,
    )
    .await;
    cookie_from(&set_cookie.expect("cookie on signup"))
}
