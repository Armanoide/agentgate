//! The `deny` subcommand: POST `/decision` with the request id and the motif
//! — the gateway journals the denial and closes the ask. The CLI never reads
//! the stores; the legacy 3-positional scope form is dropped.

use client::{
    build_client, drop_ca_for_http, load_key, post_decision, resolve_client_config, ClientError,
    DecisionKind, DecisionRequest, DecisionResponse,
};
use std::process::ExitCode;

use super::shared::{decided_by, now_ts};

pub async fn deny(id: String, reason: String, config: Option<String>) -> ExitCode {
    let Some(decided_by) = decided_by() else {
        return ExitCode::from(2);
    };
    if id.trim().is_empty() {
        eprintln!("missing request id — usage: agentgate deny <request-id> --reason <motif>");
        return ExitCode::from(2);
    }
    if reason.trim().is_empty() {
        eprintln!("deny requires a non-empty --reason");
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
        decision: DecisionKind::Deny,
        decided_by,
        reason: Some(reason),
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

/// `denied` is the success of this flow; expired and refused exit 6 with the
/// reason on stderr — an unexpected statut is an honest error, never a guess.
fn match_outcome(response: &DecisionResponse) -> ExitCode {
    match response.statut.as_str() {
        "denied" => {
            println!("denied: {}", response.raison.clone().unwrap_or_default());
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
