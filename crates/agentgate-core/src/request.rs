//! Approval-request storage contract: key, wire format, TTL. The gateway
//! writes requests; the console reads them — the format is pinned here so
//! both ends agree.

use crate::model::{ApprovalRequest, Level};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Lifetime of an open approval request — Norbert must answer within it.
pub const REQUEST_TTL: Duration = Duration::from_secs(5 * 60);

/// Storage key of a request's exact scope — one open request per
/// (agent, family, host), the same granularity as a grant.
pub fn request_key(agent: &str, family: &str, target_host: &str) -> String {
    format!("agentgate:request:{agent}:{family}:{target_host}")
}

/// Wire schema of a stored request — explicit here so the console parses
/// exactly these fields, independent of how the domain struct evolves.
#[derive(Serialize, Deserialize)]
struct RequestJson<'a> {
    agent: &'a str,
    target_host: &'a str,
    family: &'a str,
    level: Level,
    command_raw: &'a str,
}

/// Compact JSON of the request (the console parses this).
pub fn encode_request(request: &ApprovalRequest) -> String {
    // every field serializes to JSON — expect is a proof, not a risk
    serde_json::to_string(&RequestJson {
        agent: &request.agent,
        target_host: &request.target_host,
        family: &request.family,
        level: request.level,
        command_raw: &request.command_raw,
    })
    .expect("str fields always serialize")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> ApprovalRequest {
        ApprovalRequest {
            agent: "opencode".into(),
            target_host: "node1".into(),
            family: "docker restart".into(),
            level: Level::L3,
            command_raw: "docker restart nginx".into(),
        }
    }

    #[test]
    fn ttl_is_five_minutes() {
        assert_eq!(REQUEST_TTL, Duration::from_secs(5 * 60));
    }

    #[test]
    fn key_encodes_exact_scope() {
        assert_eq!(
            request_key("opencode", "docker restart", "node1"),
            "agentgate:request:opencode:docker restart:node1"
        );
    }

    #[test]
    fn encode_is_compact_scope_json_in_fixed_field_order() {
        assert_eq!(
            encode_request(&request()),
            r#"{"agent":"opencode","target_host":"node1","family":"docker restart","level":"L3","command_raw":"docker restart nginx"}"#
        );
    }
}
