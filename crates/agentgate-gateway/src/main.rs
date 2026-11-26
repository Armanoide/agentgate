//! `agentgate-gateway` — daemon stub: loads the versioned TOML config and
//! initializes logging.

use agentgate_core::config::GatewayConfig;
use anyhow::Context;
use std::{env, fs, process::ExitCode};

fn main() -> anyhow::Result<ExitCode> {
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
    tracing::info!(
        listen = %config.listen,
        postgres = %config.postgres_addr,
        redis = %config.redis_addr,
        agents = config.agents.len(),
        "gateway initialized (stub)"
    );
    Ok(ExitCode::SUCCESS)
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
