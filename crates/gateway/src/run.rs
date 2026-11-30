//! Boot the gateway: load the versioned TOML config and serve the agent-facing
//! API over TLS. Called by `agentgate serve`; `run()` never reads the process
//! environment — the CLI layer resolves the config path.

use crate::api::{router, AppState};
use crate::auth::{parse_registered_keys, RegisteredKey};
use anyhow::Context;
use engine::config::GatewayConfig;
#[cfg(feature = "fake-backend")]
use fakes::{
    FakeApprovalStore, FakeCredsProvider, FakeGrantStore, FakeLogStore, FakeSignerClient,
    FakeTargetExecutor,
};
use std::fs;
#[cfg(feature = "fake-backend")]
use std::sync::Arc;

pub async fn run(config_path: &str) -> anyhow::Result<std::process::ExitCode> {
    tracing_subscriber::fmt().init();

    let config = load_config(config_path)?;
    // TLS is the documented contract — no plain-HTTP fallback.
    let tls_cert = config
        .tls_cert
        .clone()
        .context("tls_cert is required — the agent API serves TLS only")?;
    let tls_key = config
        .tls_key
        .clone()
        .context("tls_key is required — the agent API serves TLS only")?;

    let keys = parse_registered_keys(&config)?;
    let state = wire(&config, keys)?;

    // Background hash-chain verification — read-only, enabled by default (3600s; 0 disables it).
    let _jobs = crate::jobs::spawn(&config, state.logs.clone());

    let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(&tls_cert, &tls_key)
        .await
        .with_context(|| format!("tls cert/key {}", tls_cert.display()))?;
    let listen: std::net::SocketAddr = config
        .listen
        .parse()
        .context("listen address must be host:port")?;
    tracing::info!(
        listen = %config.listen,
        agents = config.agents.len(),
        "gateway serving"
    );
    axum_server::bind_rustls(listen, tls)
        .serve(router(state).into_make_service())
        .await
        .context("serve")?;
    Ok(std::process::ExitCode::SUCCESS)
}

/// Ports behind the `fake-backend` feature: fakes only when explicitly built in.
#[cfg(feature = "fake-backend")]
fn wire(config: &GatewayConfig, keys: Vec<RegisteredKey>) -> anyhow::Result<AppState> {
    Ok(AppState {
        config: config.clone(),
        keys,
        creds: Arc::new(FakeCredsProvider),
        targets: Arc::new(FakeTargetExecutor),
        logs: Arc::new(FakeLogStore::default()),
        grants: Arc::new(FakeGrantStore::default()),
        requests: Arc::new(FakeApprovalStore::default()),
        signer: Arc::new(FakeSignerClient),
    })
}

/// Real wiring, fail-closed: every adapter builds from config and a failure
/// names the stage, not a generic refusal.
#[cfg(not(feature = "fake-backend"))]
fn wire(config: &GatewayConfig, keys: Vec<RegisteredKey>) -> anyhow::Result<AppState> {
    let creds = crate::build_creds_provider(config).context("creds provider")?;
    let targets = crate::build_target_executor(config).context("target executor")?;
    let signer = crate::build_signer_client(config).context("signer client")?;
    let grants = db::build_grant_store(config).context("grant store")?;
    let requests = db::build_approval_store(config).context("approval store")?;
    let logs = db::build_log_store(config).context("log store")?;
    Ok(AppState {
        config: config.clone(),
        keys,
        creds: std::sync::Arc::from(creds),
        targets: std::sync::Arc::from(targets),
        logs: std::sync::Arc::from(logs),
        grants: std::sync::Arc::from(grants),
        requests: std::sync::Arc::from(requests),
        signer: std::sync::Arc::from(signer),
    })
}

fn load_config(path: &str) -> anyhow::Result<GatewayConfig> {
    let text = fs::read_to_string(path).with_context(|| format!("config file {path}"))?;
    Ok(GatewayConfig::from_toml(&text)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_config(name: &str, content: &str) -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("agentgate-gw-{name}-{}.toml", std::process::id()));
        fs::write(&path, content).unwrap();
        path
    }

    #[test]
    fn loads_config_from_file_with_empty_matrix() {
        let path = temp_config(
            "empty",
            r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
"#,
        );
        let cfg = load_config(path.to_str().unwrap()).expect("file config must load");
        assert!(cfg.agents.is_empty());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn loads_example_config() {
        let path = format!(
            "{}/../../config/gateway.example.toml",
            env!("CARGO_MANIFEST_DIR")
        );
        let cfg = load_config(&path).expect("example config must load");
        assert!(!cfg.agents.is_empty());
    }

    #[test]
    fn alternative_config_loads_with_different_addresses() {
        // The alternative config is pure TOML — moving the gateway needs no recompile.
        let path = temp_config(
            "machineB-alt",
            r#"listen = "0.0.0.0:8443"
bao_addr = "https://10.99.99.3:8200"
postgres_addr = "10.99.99.3:5432"
redis_addr = "10.99.99.3:6379"
signer_socket = "/run/agentgate/signer.sock"

[[hosts]]
host = "machineB"
host_key = "ssh-ed25519 AAAA_TEST machineB"
"#,
        );
        let cfg = load_config(path.to_str().unwrap()).expect("alternative config must load");
        assert_eq!(cfg.listen, "0.0.0.0:8443");
        assert_eq!(cfg.bao_addr, "https://10.99.99.3:8200");
        assert_eq!(cfg.postgres_addr, "10.99.99.3:5432");
        assert_eq!(cfg.redis_addr, "10.99.99.3:6379");
        assert_eq!(cfg.hosts.len(), 1);
        assert_eq!(cfg.hosts[0].host, "machineB");
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn gateway_holds_no_approval_key() {
        // The gateway holds nothing that can authorize or sign — only the
        // mTLS identity for the vault and its own TLS material, all as paths.
        let path = format!(
            "{}/../../config/gateway.example.toml",
            env!("CARGO_MANIFEST_DIR")
        );
        let text = fs::read_to_string(&path).expect("example config must exist");
        for forbidden in [
            "approval_key",
            "sign_key",
            "signing_key",
            "private_key",
            "-----BEGIN",
        ] {
            assert!(
                !text.contains(forbidden),
                "example must not hold approval key material: {forbidden}"
            );
        }
        let cfg = load_config(&path).expect("example config must load");
        let key = cfg.bao_client_key.expect("bao client key path must be set");
        assert!(
            key.starts_with("/etc/agentgate/"),
            "bao client key must be a path, not a value: {}",
            key.display()
        );
    }

    #[test]
    fn missing_config_file_is_an_error() {
        assert!(load_config("/nonexistent/agentgate.toml").is_err());
    }
}
