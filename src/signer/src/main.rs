//! `agentgate-signer` — loads the TOML config and serves the signing socket.

use anyhow::Context;
use signer::{healthcheck, run, SignerConfig};
use std::{env, path::Path, process::ExitCode};

#[tokio::main]
async fn main() -> anyhow::Result<ExitCode> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--healthcheck") {
        let Some(socket) = args.get(1) else {
            eprintln!("usage: agentgate-signer --healthcheck <socket-path>");
            return Ok(ExitCode::from(2));
        };
        return Ok(healthcheck_exit(Path::new(socket)).await);
    }

    let path = args
        .first()
        .cloned()
        .or_else(|| env::var("AGENTGATE_CONFIG").ok())
        .unwrap_or_default();
    if path.is_empty() {
        eprintln!("usage: agentgate-signer <config.toml>  (or set $AGENTGATE_CONFIG)");
        return Ok(ExitCode::from(2));
    }

    let text = std::fs::read_to_string(&path).with_context(|| format!("config file {path}"))?;
    let config = SignerConfig::from_toml(&text).with_context(|| format!("config {path}"))?;
    run(config).await.context("signer socket")?;
    Ok(ExitCode::SUCCESS)
}

async fn healthcheck_exit(socket: &Path) -> ExitCode {
    match healthcheck(socket).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("healthcheck failed: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_socket(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "agentgate-signer-hc-{name}-{}.sock",
            std::process::id()
        ))
    }

    #[tokio::test]
    async fn healthcheck_succeeds_against_a_bound_socket() {
        let path = temp_socket("bound");
        let _ = std::fs::remove_file(&path);
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
        let code = healthcheck_exit(&path).await;
        assert_eq!(code, ExitCode::SUCCESS);
        drop(listener);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn healthcheck_fails_when_the_socket_is_missing() {
        let path = temp_socket("missing");
        let _ = std::fs::remove_file(&path);
        let code = healthcheck_exit(&path).await;
        assert_eq!(code, ExitCode::FAILURE);
    }
}
