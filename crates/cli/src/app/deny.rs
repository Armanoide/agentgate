//! The `deny` subcommand: journaled denial (human fallback).

use cli::{load_config, run_deny, ApproveError, DenyArgs};
use db::{build_approval_store, build_log_store};
use std::process::ExitCode;

use super::shared::{build_store, current_pin, decided_by, resolve};

pub async fn deny(agent: String, family: String, host: String, reason: String) -> ExitCode {
    let Some(path) = resolve(None, "AGENTGATE_CONFIG") else {
        eprintln!(
            "usage: agentgate deny <agent> <family> <host> --reason <motif>  (or set $AGENTGATE_CONFIG)"
        );
        return ExitCode::from(2);
    };
    let Some(decided_by) = decided_by() else {
        return ExitCode::from(2);
    };
    let config = match load_config(&path) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("{}", error.message());
            return ExitCode::from(error.exit_code());
        }
    };
    let Some(approvals) = build_store(&config, build_approval_store) else {
        return ExitCode::from(9);
    };
    let Some(logs) = build_store(&config, build_log_store) else {
        return ExitCode::from(9);
    };
    let pin = current_pin(&config, &host);
    if pin.is_empty() {
        eprintln!("host {host} not pinned in config — refusing approval");
        return ExitCode::from(6);
    }
    let args = DenyArgs {
        agent,
        family,
        host,
        reason,
    };
    match run_deny(&*approvals, &*logs, &args, &pin, &decided_by).await {
        Ok(message) => {
            println!("{message}");
            ExitCode::SUCCESS
        }
        Err(ApproveError::Refused(reason)) => {
            eprintln!("refused: {reason}");
            ExitCode::from(6)
        }
        Err(ApproveError::Usage(reason)) => {
            eprintln!("{reason}");
            ExitCode::from(2)
        }
        Err(ApproveError::Store(e)) => {
            eprintln!("deny failed: {e}");
            ExitCode::from(9)
        }
    }
}
