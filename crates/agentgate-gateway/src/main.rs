//! `agentgate-gateway` — loads the versioned TOML config and serves the
//! agent-facing API over TLS.

use agentgate_core::config::GatewayConfig;
#[cfg(feature = "fake-backend")]
use agentgate_fakes::{
    FakeApprovalStore, FakeCredsProvider, FakeGrantStore, FakeLogStore, FakeSignerClient,
    FakeTargetExecutor,
};
use agentgate_gateway::api::{router, AppState};
use agentgate_gateway::auth::{parse_registered_keys, RegisteredKey};
use anyhow::Context;
#[cfg(feature = "fake-backend")]
use std::sync::Arc;
use std::{env, fs, process::ExitCode};

#[tokio::main]
async fn main() -> anyhow::Result<ExitCode> {
    tracing_subscriber::fmt().init();

    let path = match env::args().nth(1) {
        Some(p) => p,
        None => env::var("AGENTGATE_CONFIG").unwrap_or_default(),
    };
    if path.is_empty() {
        eprintln!("usage: agentgate-gateway <config.toml>  (or set $AGENTGATE_CONFIG)");
        return Ok(ExitCode::from(2));
    }

    let config = load_config(&path)?;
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
    Ok(ExitCode::SUCCESS)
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

/// Fail-closed default: real creds builds from config, but no real executor
/// or logstore adapter exists — refuse to serve on fakes.
#[cfg(not(feature = "fake-backend"))]
fn wire(config: &GatewayConfig, keys: Vec<RegisteredKey>) -> anyhow::Result<AppState> {
    let creds =
        agentgate_gateway::build_creds_provider(config).context("creds provider backend")?;
    let _ = (keys, creds);
    anyhow::bail!(
        "no real executor/logstore adapter exists yet — build with --features fake-backend"
    );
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
    fn missing_config_file_is_an_error() {
        assert!(load_config("/nonexistent/agentgate.toml").is_err());
    }
}
