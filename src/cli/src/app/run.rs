//! The `run` subcommand: submit one command through the gateway. Values
//! resolve flag > env > client config file — the flow itself is unchanged.

use client::{drop_ca_for_http, resolve_client_config, run as client_run, ClientError, RunArgs};
use std::process::ExitCode;

pub async fn run_command(
    commande: String,
    cible: String,
    user: String,
    gateway: Option<String>,
    agent_key: Option<String>,
    gateway_ca: Option<String>,
) -> ExitCode {
    let config = match resolve_client_config(
        None,
        gateway.as_deref(),
        agent_key.as_deref(),
        gateway_ca.as_deref(),
    ) {
        Ok(config) => config,
        Err(ClientError::Usage(message)) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
        Err(ClientError::Connexion(message)) => {
            eprintln!("{message}");
            return ExitCode::from(9);
        }
    };
    let gateway_ca = drop_ca_for_http(&config.gateway_url, config.gateway_ca);
    match client_run(&RunArgs {
        gateway: config.gateway_url,
        agent_key: config.agent_key,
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
