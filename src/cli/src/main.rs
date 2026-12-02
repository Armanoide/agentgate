//! `agentgate` — single binary: gateway daemon (`serve`), agent client (`run`),
//! the terminal approve/deny fallback, and `identity` keygen.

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
        Commands::Approve { id, config } => app::approve::approve(id, config).await,
        Commands::Deny { id, reason, config } => app::deny::deny(id, reason, config).await,
        Commands::Identity { kind, name, force } => app::identity::identity(&kind, &name, force),
    }
}
