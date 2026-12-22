//! Protected console views: queue, grants, history, chain status, SSE events,
//! health, agents, classify and decide.

use domain::wire::DecisionKind;
use serde::Deserialize;

mod actions;
mod chain;
mod health;
mod history;
mod queue;

pub(super) use actions::{classify_command, decide};
pub(super) use chain::chain_status;
pub(super) use health::{health, list_agents};
pub(super) use history::history;
pub(super) use queue::{events, list_grants, list_queue, revoke_grant};

#[derive(Deserialize)]
pub(super) struct RevokeGrantRequest {
    agent: String,
    family: String,
    target_host: String,
}

#[derive(Deserialize)]
pub(super) struct HistoryParams {
    limit: Option<String>,
    offset: Option<String>,
    agent: Option<String>,
    host: Option<String>,
    level: Option<String>,
    pattern: Option<String>,
    from: Option<String>,
    to: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct ClassifyRequest {
    command: String,
}

#[derive(Deserialize)]
pub(super) struct DecideBody {
    id: String,
    /// "approve" | "deny" — an unknown value is a serde error, never a default.
    kind: DecisionKind,
    #[serde(default)]
    reason: Option<String>,
}
