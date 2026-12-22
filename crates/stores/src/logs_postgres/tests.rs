use super::*;

fn toml_with_pg(addr: &str) -> GatewayConfig {
    GatewayConfig::from_toml(&format!(
        r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "{addr}"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
"#
    ))
    .expect("config must parse")
}

#[tokio::test]
async fn unreachable_postgres_fails_as_log_store_error() {
    let store = build_log_store(&toml_with_pg("127.0.0.1:1")).expect("store");
    let err = store
        .search(&LogFilter::default())
        .await
        .expect_err("unreachable postgres must fail");
    assert!(matches!(err, CoreError::LogStore(_)), "{err}");
}
