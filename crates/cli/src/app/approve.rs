//! The `approve` subcommand: grant + journaled approval (human fallback).

use cli::{load_config, run_approve, ApproveArgs, ApproveError};
use db::{build_approval_store, build_grant_store, build_log_store};
use engine::grant::DEFAULT_GRANT_TTL;
use std::process::ExitCode;

use super::shared::{build_store, current_pin, decided_by, resolve};

pub async fn approve(agent: String, family: String, host: String) -> ExitCode {
    let Some(path) = resolve(None, "AGENTGATE_CONFIG") else {
        eprintln!("usage: agentgate approve <agent> <family> <host>  (or set $AGENTGATE_CONFIG)");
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
    let Some(grants) = build_store(&config, build_grant_store) else {
        return ExitCode::from(9);
    };
    let pin = current_pin(&config, &host);
    if pin.is_empty() {
        eprintln!("host {host} not pinned in config — refusing approval");
        return ExitCode::from(6);
    }
    let args = ApproveArgs {
        agent,
        family,
        host,
    };
    match run_approve(&*approvals, &*grants, &*logs, &args, &pin, &decided_by).await {
        Ok(()) => {
            println!(
                "approved: grant placed (TTL {} h) for ({}, {}, {})",
                DEFAULT_GRANT_TTL.as_secs() / 3600,
                args.agent,
                args.family,
                args.host
            );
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
            eprintln!(
                "approve failed: {e} — the grant may already be placed; check Redis/Postgres before re-running"
            );
            ExitCode::from(9)
        }
    }
}
