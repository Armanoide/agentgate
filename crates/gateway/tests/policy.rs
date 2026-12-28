mod harness;
use axum::http::{Method, StatusCode};
use domain::config::GatewayConfig;
use fixtures::keypair;
use harness::decision::{harness_with_clock, token_file};
use harness::send;
use memory::MemoryClock;
use std::sync::Arc;

const TOKEN: &str = "test-operator-token";

fn config_with(token_path: &std::path::Path) -> GatewayConfig {
    let a1 = keypair().public;
    let a2 = keypair().public;
    let a3 = keypair().public;
    let toml = format!(
        r#"{base}operator_name = "operatorA"
operator_token_file = "{token}"

[[agents]]
name = "agent1"
public_key = "{a1}"
allowed_hosts = ["host1"]
allowed_families = ["docker restart"]
allowed_operations = ["restart systemctl cron.service", "restart docker nginx"]

[[agents]]
name = "agent2"
public_key = "{a2}"
allowed_hosts = ["host1", "host2"]
allowed_families = ["docker restart"]
allowed_operations = ["restart docker nginx", "restart docker redis"]

[[agents]]
name = "agent3"
public_key = "{a3}"
allowed_hosts = ["host2"]
allowed_families = ["docker restart"]
allowed_operations = ["restart docker postgres"]

[[hosts]]
host = "host1"
host_key = "ssh-ed25519 AAAA_PINNED host1"

[[hosts]]
host = "host2"
host_key = "ssh-ed25519 AAAA_PINNED host2"
"#,
        base = harness::base_toml("127.0.0.1:5432"),
        token = token_path.display()
    );
    GatewayConfig::from_toml(&toml).expect("config must parse")
}

fn harness() -> harness::decision::Harness {
    harness_with_clock(config_with(&token_file()), Arc::new(MemoryClock::default()))
}

#[tokio::test]
async fn valid_token_returns_sorted_deduped_union_for_host() {
    let harness = harness();
    let (status, _, bytes) = send(
        &harness.state,
        Method::GET,
        "/api/policy?host=host1",
        None,
        &[("X-Operator-Token", TOKEN)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["host"], "host1");
    assert_eq!(
        json["operations"],
        serde_json::json!([
            "restart docker nginx",
            "restart docker redis",
            "restart systemctl cron.service"
        ])
    );
}

#[tokio::test]
async fn valid_token_returns_only_agents_allowed_on_that_host() {
    let harness = harness();
    let (status, _, bytes) = send(
        &harness.state,
        Method::GET,
        "/api/policy?host=host2",
        None,
        &[("X-Operator-Token", TOKEN)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["host"], "host2");
    assert_eq!(
        json["operations"],
        serde_json::json!([
            "restart docker nginx",
            "restart docker postgres",
            "restart docker redis"
        ])
    );
}

#[tokio::test]
async fn wrong_token_is_forbidden() {
    let harness = harness();
    let (status, _, _) = send(
        &harness.state,
        Method::GET,
        "/api/policy?host=host1",
        None,
        &[("X-Operator-Token", "wrong-token")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn missing_token_is_unauthorized() {
    let harness = harness();
    let (status, _, _) = send(
        &harness.state,
        Method::GET,
        "/api/policy?host=host1",
        None,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn missing_token_file_fails_closed() {
    let mut harness = harness();
    harness.state.config.operator_token_file = None;
    let (status, _, _) = send(
        &harness.state,
        Method::GET,
        "/api/policy?host=host1",
        None,
        &[("X-Operator-Token", TOKEN)],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn host_query_is_trimmed_before_lookup() {
    let harness = harness();
    let (status, _, bytes) = send(
        &harness.state,
        Method::GET,
        "/api/policy?host=%20host1%20",
        None,
        &[("X-Operator-Token", TOKEN)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["host"], "host1");
}

#[tokio::test]
async fn unknown_host_is_not_found() {
    let harness = harness();
    let (status, _, _) = send(
        &harness.state,
        Method::GET,
        "/api/policy?host=nope",
        None,
        &[("X-Operator-Token", TOKEN)],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn missing_host_parameter_is_bad_request() {
    let harness = harness();
    let (status, _, _) = send(
        &harness.state,
        Method::GET,
        "/api/policy",
        None,
        &[("X-Operator-Token", TOKEN)],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
