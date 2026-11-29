//! Approval-request storage contract: key, wire format, TTL. The gateway
//! writes requests; the console reads them — the format is pinned here so
//! both ends agree.

use crate::error::CoreError;
use crate::model::{ApprovalRequest, Level};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Lifetime of an open approval request — the operator must answer within it.
pub const REQUEST_TTL: Duration = Duration::from_secs(5 * 60);

/// Storage key of a request's exact scope — one open request per
/// (agent, family, host), the same granularity as a grant.
pub fn request_key(agent: &str, family: &str, target_host: &str) -> String {
    format!("agentgate:request:{agent}:{family}:{target_host}")
}

/// Wire schema of a stored request — explicit here so the console parses
/// exactly these fields, independent of how the domain struct evolves.
/// `expires_at` (epoch seconds) is the honest expiry: the request lives
/// inside the store's safety TTL but lapses at `expires_at`.
#[derive(Serialize, Deserialize)]
struct RequestJson<'a> {
    agent: &'a str,
    target_host: &'a str,
    family: &'a str,
    level: Level,
    command_raw: &'a str,
    host_key: &'a str,
    expires_at: u64,
}

/// Parse a stored request back — fail-closed: anything malformed is an error.
/// Returns the request plus its expiry (epoch seconds).
pub fn decode_request(value: &str) -> Result<(ApprovalRequest, u64), CoreError> {
    let json: RequestJson = serde_json::from_str(value)
        .map_err(|e| CoreError::RequestStore(format!("request json: {e}")))?;
    Ok((
        ApprovalRequest {
            agent: json.agent.to_string(),
            target_host: json.target_host.to_string(),
            family: json.family.to_string(),
            level: json.level,
            command_raw: json.command_raw.to_string(),
            host_key: json.host_key.to_string(),
        },
        json.expires_at,
    ))
}

/// Compact JSON of the request (the console parses this).
pub fn encode_request(request: &ApprovalRequest, expires_at: u64) -> String {
    // every field serializes to JSON — expect is a proof, not a risk
    serde_json::to_string(&RequestJson {
        agent: &request.agent,
        target_host: &request.target_host,
        family: &request.family,
        level: request.level,
        command_raw: &request.command_raw,
        host_key: &request.host_key,
        expires_at,
    })
    .expect("str fields always serialize")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> ApprovalRequest {
        ApprovalRequest {
            agent: "harnessA".into(),
            target_host: "machineA".into(),
            family: "docker restart".into(),
            level: Level::L3,
            command_raw: "docker restart nginx".into(),
            host_key: "ssh-ed25519 AAAA_TEST machineA".into(),
        }
    }

    #[test]
    fn ttl_is_five_minutes() {
        assert_eq!(REQUEST_TTL, Duration::from_secs(5 * 60));
    }

    #[test]
    fn key_encodes_exact_scope() {
        assert_eq!(
            request_key("harnessA", "docker restart", "machineA"),
            "agentgate:request:harnessA:docker restart:machineA"
        );
    }

    #[test]
    fn decode_roundtrip() {
        let encoded = encode_request(&request(), 1_700_000_300);
        let (decoded, expires_at) = decode_request(&encoded).expect("valid json");
        assert_eq!(decoded, request());
        assert_eq!(expires_at, 1_700_000_300);
    }

    #[test]
    fn decode_malformed_fails_closed() {
        for bad in [
            "",
            "not json",
            r#"{"agent":"a"}"#,
            r#"{"agent":1,"target_host":"h","family":"f","level":"L3","command_raw":"c"}"#,
        ] {
            assert!(
                matches!(decode_request(bad), Err(CoreError::RequestStore(_))),
                "{bad:?} must be refused"
            );
        }
    }

    #[test]
    fn encode_is_compact_scope_json_in_fixed_field_order() {
        assert_eq!(
            encode_request(&request(), 1_700_000_300),
            r#"{"agent":"harnessA","target_host":"machineA","family":"docker restart","level":"L3","command_raw":"docker restart nginx","host_key":"ssh-ed25519 AAAA_TEST machineA","expires_at":1700000300}"#
        );
    }
}
