//! The `serve` subcommand: boot the gateway daemon.

use std::process::ExitCode;

use super::shared::resolve;

pub async fn serve(config: Option<String>) -> ExitCode {
    let Some(path) = resolve(config, "AGENTGATE_CONFIG") else {
        eprintln!("usage: agentgate serve --config <path>  (or set $AGENTGATE_CONFIG)");
        return ExitCode::from(2);
    };
    match gateway::run(&path).await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("gateway: {error:#}");
            ExitCode::from(1)
        }
    }
}
