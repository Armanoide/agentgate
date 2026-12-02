//! The `run` subcommand: submit one command through the gateway.

use client::{drop_ca_for_http, run as client_run, ClientError, RunArgs};
use std::process::ExitCode;

use super::shared::resolve;

pub async fn run_command(
    commande: String,
    cible: String,
    user: String,
    gateway: Option<String>,
    agent_key: Option<String>,
    gateway_ca: Option<String>,
) -> ExitCode {
    let Some(gateway) = resolve(gateway, "AGENTGATE_GATEWAY_URL") else {
        eprintln!("missing gateway URL — pass --gateway or set $AGENTGATE_GATEWAY_URL");
        return ExitCode::from(2);
    };
    let Some(agent_key) = resolve(agent_key, "AGENTGATE_AGENT_KEY") else {
        eprintln!("missing agent key — pass --agent-key or set $AGENTGATE_AGENT_KEY");
        return ExitCode::from(2);
    };
    let gateway_ca = drop_ca_for_http(&gateway, resolve(gateway_ca, "AGENTGATE_GATEWAY_CA"));
    match client_run(&RunArgs {
        gateway,
        agent_key,
        gateway_ca,
        commande,
        cible,
        user,
    })
    .await
    {
        Ok(code) => ExitCode::from(code),
        Err(ClientError::Usage(message)) => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
        Err(ClientError::Connexion(message)) => {
            eprintln!("{message}");
            ExitCode::from(9)
        }
    }
}
