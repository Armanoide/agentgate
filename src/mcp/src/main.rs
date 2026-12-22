//! `agentgate-mcp` — stdio MCP server exposing the `run` tool. Composition
//! root only: client config (flag-free — env > client TOML file) + the gateway
//! client, then serve. No stores, no gateway.toml: round 2 goes through
//! `/api/decision`. Diagnostics go to stderr — stdout is the MCP channel and
//! must carry protocol frames only.

use agentgate_mcp::{AgentGateMcp, Gateway};
use rmcp::{transport::stdio, ServiceExt};
use std::process::ExitCode;

fn resolve_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

#[tokio::main]
async fn main() -> ExitCode {
    // env wins, then the client config file ($AGENTGATE_CONFIG or
    // ~/.config/agentgate/config.toml) — the gateway's serve config is never read.
    let config = match client::resolve_client_config(None, None, None, None) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let gateway_ca = client::drop_ca_for_http(&config.gateway_url, config.gateway_ca);
    let key = match client::load_key(std::path::Path::new(&config.agent_key)) {
        Ok(key) => key,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let http = match client::build_client(gateway_ca.as_deref()) {
        Ok(http) => http,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let operator_token = match client::read_operator_token() {
        Ok(token) => token,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };

    // Ephemeral per-process key: a retry lands in this same stdio session.
    let mut codec_key = [0u8; 32];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut codec_key);
    let codec = match rmcp::model::RequestStateCodec::try_new(codec_key.to_vec()) {
        Ok(codec) => codec,
        Err(e) => {
            eprintln!("cannot build request-state codec: {e}");
            return ExitCode::from(9);
        }
    };

    let server = AgentGateMcp::new(
        Gateway::new(config.gateway_url, http, key).with_operator_token(operator_token),
        codec,
        resolve_env("USER"),
    );

    match server.serve(stdio()).await {
        Ok(server) => {
            let _ = server.waiting().await;
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("mcp server failed: {e}");
            ExitCode::from(9)
        }
    }
}
