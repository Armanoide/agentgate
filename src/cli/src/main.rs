//! `agentgate` — single binary: gateway daemon (`serve`), agent client (`run`),
//! and the terminal approve/deny fallback.

mod app;

use clap::Parser;
use cli::{Cli, Commands};
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Serve { config } => app::serve::serve(config).await,
        Commands::Run {
            commande,
            cible,
            user,
            gateway,
            agent_key,
            gateway_ca,
        } => app::run::run_command(commande, cible, user, gateway, agent_key, gateway_ca).await,
        Commands::Approve { targets, config } => app::approve::approve(targets, config).await,
        Commands::Deny {
            targets,
            reason,
            config,
        } => app::deny::deny(targets, reason, config).await,
    }
}
