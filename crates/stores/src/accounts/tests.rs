use super::redis::{parse_session, renewal_plan, session_key};
use super::*;
use std::time::Duration;

fn config(pg: &str, redis: &str) -> GatewayConfig {
    GatewayConfig::from_toml(&format!(
        r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "{pg}"
redis_addr = "{redis}"
signer_socket = "/run/agentgate/signer.sock"
"#
    ))
    .expect("config must parse")
}

#[test]
fn stores_build_from_bare_host_port_without_io() {
    let cfg = config("127.0.0.1:5432", "127.0.0.1:6379");
    assert!(build_user_store(&cfg).is_ok());
    assert!(build_session_store(&cfg).is_ok());
}

#[tokio::test]
async fn unreachable_redis_session_store_fails_fast() {
    let cfg = config("127.0.0.1:5432", "127.0.0.1:1");
    let store = build_session_store(&cfg).expect("store");
    let err = store
        .create("t", "op", Duration::from_secs(60))
        .await
        .expect_err("unreachable redis must fail");
    assert!(matches!(err, CoreError::RequestStore(_)), "{err}");
}

#[test]
fn session_key_is_namespaced() {
    assert_eq!(session_key("abc"), "agentgate:session:abc");
}

#[test]
fn session_value_parses_current_and_legacy_shapes() {
    assert_eq!(
        parse_session("operator|1700000000"),
        ("operator", Some(1_700_000_000))
    );
    assert_eq!(parse_session("operator"), ("operator", None));
    assert_eq!(parse_session("operator|bad"), ("operator|bad", None));
    // legacy usernames that contain a pipe stay intact
    assert_eq!(parse_session("op|erator"), ("op|erator", None));
    assert_eq!(
        parse_session("op|erator|1700000000"),
        ("op|erator", Some(1_700_000_000))
    );
}

#[test]
fn renewal_plan_allows_caps_and_rejects_too_old() {
    let ttl = Duration::from_secs(3600);
    let max_age = Duration::from_secs(12 * 3600);
    let now = 1_700_000_000;

    // young session slides by the full TTL
    assert_eq!(
        renewal_plan(now, Some(now - 600), ttl, max_age),
        Some((3600, false))
    );
    // near the cap, the renewal is clipped to the remaining age budget
    assert_eq!(
        renewal_plan(now, Some(now - (11 * 3600 + 30 * 60)), ttl, max_age),
        Some((1800, false))
    );
    // at or past max age → rejected
    assert_eq!(
        renewal_plan(now, Some(now - max_age.as_secs()), ttl, max_age),
        None
    );
    assert_eq!(
        renewal_plan(now, Some(now - max_age.as_secs() - 1), ttl, max_age),
        None
    );
    // zero max age always rejects
    assert_eq!(renewal_plan(now, Some(now), ttl, Duration::ZERO), None);
    // legacy value: creation stamped now, first renew uses the full TTL
    assert_eq!(renewal_plan(now, None, ttl, max_age), Some((3600, true)));
}
