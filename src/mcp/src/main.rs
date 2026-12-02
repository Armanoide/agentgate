//! `agentgate-mcp` — stdio MCP server exposing the `run` tool. Composition
//! root only: env + config + real stores, then serve. Diagnostics go to
//! stderr — stdout is the MCP channel and must carry protocol frames only.

use agentgate_mcp::{AgentGateMcp, Gateway};
use rmcp::{transport::stdio, ServiceExt};
use std::process::ExitCode;
use std::sync::Arc;

/// Where the gateway daemon reads its config — same default as the CLI.
const DEFAULT_CONFIG_PATH: &str = "/etc/agentgate/gateway.toml";

fn resolve_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

#[tokio::main]
async fn main() -> ExitCode {
    let Some(gateway_url) = resolve_env("AGENTGATE_GATEWAY_URL") else {
        eprintln!("missing gateway URL — set $AGENTGATE_GATEWAY_URL");
        return ExitCode::from(2);
    };
    let Some(agent_key_path) = resolve_env("AGENTGATE_AGENT_KEY") else {
        eprintln!("missing agent key — set $AGENTGATE_AGENT_KEY");
        return ExitCode::from(2);
    };
    let gateway_ca = client::drop_ca_for_http(&gateway_url, resolve_env("AGENTGATE_GATEWAY_CA"));
    let config_path = resolve_env("AGENTGATE_CONFIG").unwrap_or_else(|| DEFAULT_CONFIG_PATH.into());

    let config = match cli::load_config(&config_path) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("{}", e.message());
            return ExitCode::from(e.exit_code());
        }
    };
    let key = match client::load_key(std::path::Path::new(&agent_key_path)) {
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
    let Some(approvals) = build("approval store", db::build_approval_store, &config) else {
        return ExitCode::from(9);
    };
    let Some(grants) = build("grant store", db::build_grant_store, &config) else {
        return ExitCode::from(9);
    };
    let Some(logs) = build("log store", db::build_log_store, &config) else {
        return ExitCode::from(9);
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
        Gateway::new(gateway_url, http, key),
        config,
        approvals,
        grants,
        logs,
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

fn build<T: ?Sized>(
    what: &str,
    f: impl Fn(&engine::config::GatewayConfig) -> Result<Box<T>, engine::error::CoreError>,
    config: &engine::config::GatewayConfig,
) -> Option<Arc<T>> {
    match f(config) {
        Ok(store) => Some(Arc::from(store)),
        Err(e) => {
            eprintln!("cannot build {what}: {e}");
            None
        }
    }
}
