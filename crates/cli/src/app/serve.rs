//! The `serve` subcommand: boot the gateway daemon.

use std::process::ExitCode;

use super::shared::resolve_config;

pub async fn serve(config: Option<String>) -> ExitCode {
    let path = resolve_config(config.as_deref());
    match gateway::run(&path).await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("gateway: {error:#}");
            ExitCode::from(1)
        }
    }
}
