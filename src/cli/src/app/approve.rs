//! The `approve` subcommand: POST `/decision` with the request id — the
//! gateway resolves the scope, guards the pin and places the grant. The CLI
//! never reads the stores; the legacy 3-positional scope form is dropped.

use client::{
    build_client, drop_ca_for_http, load_key, post_decision, resolve_client_config, ClientError,
    DecisionKind, DecisionRequest, DecisionResponse,
};
use std::process::ExitCode;

use super::shared::{decided_by, now_ts};

pub async fn approve(id: String, config: Option<String>) -> ExitCode {
    let Some(decided_by) = decided_by() else {
        return ExitCode::from(2);
    };
    if id.trim().is_empty() {
        eprintln!("missing request id — usage: agentgate approve <request-id>");
        return ExitCode::from(2);
    }
    let config = match resolve_client_config(config.as_deref(), None, None, None) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };
    let ca = drop_ca_for_http(&config.gateway_url, config.gateway_ca);
    let key = match load_key(std::path::Path::new(&config.agent_key)) {
        Ok(key) => key,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };
    let http = match build_client(ca.as_deref()) {
        Ok(http) => http,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(9);
        }
    };
    let request = DecisionRequest {
        id,
        decision: DecisionKind::Approve,
        decided_by,
        reason: None,
        ts: now_ts(),
    };
    match post_decision(&http, &config.gateway_url, &key, &request).await {
        Ok(response) => match_outcome(&response),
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

/// The gateway's honest answer, mapped to exit codes: granted is the only
/// success; expired and refused both exit 6 with the reason on stderr.
fn match_outcome(response: &DecisionResponse) -> ExitCode {
    match response.statut.as_str() {
        "granted" => {
            println!("approved");
            ExitCode::SUCCESS
        }
        "expired" | "refused" => {
            eprintln!("refused: {}", response.raison.clone().unwrap_or_default());
            ExitCode::from(6)
        }
        other => {
            eprintln!("unexpected gateway statut: {other}");
            ExitCode::from(9)
        }
    }
}
