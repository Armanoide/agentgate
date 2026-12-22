//! `agentgate-mcp` — MCP front for the command-run flow. Thin framing only:
//! classification, grants and enforcement stay gateway-side; the approval
//! answer POSTs `/api/decision` — the MCP never touches stores or gateway config.
//!
//! The approval dialog uses the modern MRTR pattern (protocol `2026-07-28`):
//! round 1 POSTs `/api/command`; a `pending` envelope answers `inputRequired`
//! with one form elicitation (approve/deny) plus an HMAC-sealed `requestState`.
//! The client renders the form and retries; round 2 verifies the state, then
//! POSTs `/api/decision` and re-POSTs `/api/command` (approve) or reports the denial.

use serde::{Deserialize, Serialize};

mod error;
mod gateway;
mod render;
#[cfg(test)]
mod render_tests;
mod server;
#[cfg(test)]
mod tests;

pub use error::McpError;
pub use gateway::Gateway;
pub use server::AgentGateMcp;

/// The single tool the server exposes.
pub const TOOL_NAME: &str = "run";

/// The key under which the approval form rides in `inputRequests`/`inputResponses`.
pub const FORM_KEY: &str = "form";

/// Tool arguments, as the agent sends them.
#[derive(Debug, Deserialize)]
pub struct RunToolParams {
    /// The shell command to run on the target.
    pub command: String,
    /// The target host.
    pub host: String,
    /// Target unix user.
    pub user: String,
}

/// The progress the server carries across the MRTR round-trip, sealed into
/// `requestState` (untrusted client echo — HMAC-verified on the way back).
#[derive(Debug, Serialize, Deserialize)]
pub struct Pending {
    pub id: String,
    pub command: String,
    pub host: String,
    pub user: String,
}
