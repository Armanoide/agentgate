mod harness;
use axum::http::{Method, StatusCode};
use domain::config::GatewayConfig;
use domain::model::Grant;
use gateway::api::AppState;
use harness::console::{call, login_cookie, queue_state, state};
use memory::{
    MemoryApprovalStore, MemoryCredsProvider, MemoryGrantStore, MemoryLogStore, MemorySessionStore,
    MemorySignerClient, MemoryTargetExecutor, MemoryUserStore,
};
use std::sync::Arc;

/// State with two registered agents for the `/agents` inventory tests.
fn state_with_agents() -> AppState {
    let config = GatewayConfig::from_toml(
        r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"

[[agents]]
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
    )
    .expect("config must parse");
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

#[tokio::test]
async fn agents_list_is_honest() {
    let state = state_with_agents();
    let cookie = login_cookie(&state).await;
    let (status, json, _) = call(
        &state,
        Method::GET,
        "/api/console/agents",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let agents = json["agents"].as_array().expect("agents array");
    assert_eq!(agents.len(), 2, "{json}");
    assert_eq!(agents[0]["name"], "agent1");
    assert_eq!(agents[0]["allowed_families"], serde_json::json!(["df"]));
    assert_eq!(agents[1]["name"], "agent2");
    // the wire carries public material only — private keys never leave config
    let raw = json.to_string();
    for leak in ["private_key", "secret"] {
        assert!(!raw.contains(leak), "{leak} leaked: {raw}");
    }
}

#[tokio::test]
async fn classify_returns_level_and_family() {
    let state = state();
    let cookie = login_cookie(&state).await;

    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/classify",
        Some(r#"{"command":"ls"}"#),
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["level"], "LSafe");
    assert_eq!(json["family"], "ls");

    // writes match no known-read entry — fail closed, but the dry-run still answers
    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/classify",
        Some(r#"{"command":"rm -rf /"}"#),
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["level"], "LDanger");

    // subcommand verbs report the two-word family
    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/classify",
        Some(r#"{"command":"docker ps"}"#),
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["level"], "LSafe");
    assert_eq!(json["family"], "docker ps");
}

#[tokio::test]
async fn grants_list_and_revoke_flow() {
    let (state, _, _, _) = queue_state();
    let cookie = login_cookie(&state).await;
    let grant = |agent: &str| Grant {
        agent: agent.into(),
        family: "docker restart".into(),
        target_host: "host1".into(),
    };
    state
        .grants
        .put(&grant("agent1"), std::time::Duration::from_secs(300))
        .await
        .expect("put");
    state
        .grants
        .put(&grant("agent2"), std::time::Duration::from_secs(300))
        .await
        .expect("put");

    let (status, json, _) = call(
        &state,
        Method::GET,
        "/api/console/grants",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let rows = json["grants"].as_array().expect("array");
    assert_eq!(rows.len(), 2, "{json}");
    assert_eq!(rows[0]["agent"], "agent1", "insertion order");
    assert!(rows[0]["remaining_sec"].as_u64().expect("ttl") > 0);

    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/grants/revoke",
        Some(r#"{"agent":"agent1","family":"docker restart","target_host":"host1"}"#),
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["revoked"], true);

    let (_, json, _) = call(
        &state,
        Method::GET,
        "/api/console/grants",
        None,
        Some(&cookie),
    )
    .await;
    let rows = json["grants"].as_array().expect("array");
    assert_eq!(rows.len(), 1, "revoked grant leaves the list: {json}");
    assert_eq!(rows[0]["agent"], "agent2");

    // a second revoke, then an unknown scope — both honest 404s
    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/grants/revoke",
        Some(r#"{"agent":"agent1","family":"docker restart","target_host":"host1"}"#),
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{json}");
    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/grants/revoke",
        Some(r#"{"agent":"ghost","family":"no family","target_host":"nowhere"}"#),
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{json}");
}
