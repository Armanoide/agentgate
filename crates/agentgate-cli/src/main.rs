//! `agentgate-cli` — terminal approve fallback. Wires the real Redis/Postgres
//! adapters and hands them to the approve flow.

use agentgate_cli::{load_config, parse_approve_args, run_approve, ApproveError};
use agentgate_core::grant::DEFAULT_GRANT_TTL;
use agentgate_gateway::{build_approval_store, build_grant_store, build_log_store};
use std::process::ExitCode;

/// Build once, report honestly — a config failure is not an approval success.
fn build_store<T: ?Sized>(
    config: &agentgate_core::config::GatewayConfig,
    build: impl Fn(
        &agentgate_core::config::GatewayConfig,
    ) -> Result<Box<T>, agentgate_core::error::CoreError>,
) -> Option<Box<T>> {
    match build(config) {
        Ok(store) => Some(store),
        Err(error) => {
            eprintln!("config error: {error}");
            None
        }
    }
}

fn usage() -> ExitCode {
    eprintln!("usage: agentgate-cli <config.toml> approve <agent> <family> <host>");
    eprintln!("       or: AGENTGATE_CONFIG=<config> agentgate-cli approve <agent> <family> <host>");
    ExitCode::from(2)
}

#[tokio::main]
async fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let (path, args): (String, Vec<String>) = match argv.first().map(String::as_str) {
        Some("approve") => (
            std::env::var("AGENTGATE_CONFIG").unwrap_or_default(),
            argv[1..].to_vec(),
        ),
        Some(_) => {
            let config_path = argv[0].clone();
            match argv.get(1).map(String::as_str) {
                Some("approve") => (config_path, argv[2..].to_vec()),
                _ => return usage(),
            }
        }
        None => return usage(),
    };
    if path.is_empty() {
        return usage();
    }
    let args = match parse_approve_args(&args) {
        Ok(args) => args,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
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
    let Some(grants) = build_store(&config, build_grant_store) else {
        return ExitCode::from(9);
    };
    let Some(logs) = build_store(&config, build_log_store) else {
        return ExitCode::from(9);
    };

    match run_approve(&*approvals, &*grants, &*logs, &args).await {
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
