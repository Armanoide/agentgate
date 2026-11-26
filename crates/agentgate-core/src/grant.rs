//! Grant coverage: a command is covered when its (agent, family, host) scope
//! matches an unexpired grant. Pure logic — expiry is judged by the caller's
//! clock, matching by this module.

use crate::model::Grant;
use std::time::Duration;

/// Approval lifetime when the request does not specify one.
pub const DEFAULT_GRANT_TTL: Duration = Duration::from_secs(2 * 60 * 60);

/// A grant covers only its exact scope — it must never leak to another
/// agent, family or host.
pub fn matches(grant: &Grant, agent: &str, family: &str, target_host: &str) -> bool {
    grant.agent == agent && grant.family == family && grant.target_host == target_host
}

/// TTL to put on a grant: the requested one, else the default.
pub fn ttl_or_default(requested: Option<Duration>) -> Duration {
    requested.unwrap_or(DEFAULT_GRANT_TTL)
}
