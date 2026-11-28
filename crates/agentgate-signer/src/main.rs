//! `agentgate-signer` — loads the TOML config and serves the signing socket.

use agentgate_signer::{run, SignerConfig};
use anyhow::Context;
use std::{env, process::ExitCode};

#[tokio::main]
async fn main() -> anyhow::Result<ExitCode> {
    let path = match env::args().nth(1) {
        Some(p) => p,
        None => env::var("AGENTGATE_CONFIG").unwrap_or_default(),
    };
    if path.is_empty() {
        eprintln!("usage: agentgate-signer <config.toml>  (or set $AGENTGATE_CONFIG)");
        return Ok(ExitCode::from(2));
    }

    let text = std::fs::read_to_string(&path).with_context(|| format!("config file {path}"))?;
    let config = SignerConfig::from_toml(&text).with_context(|| format!("config {path}"))?;
    run(config).await.context("signer socket")?;
    Ok(ExitCode::SUCCESS)
}
