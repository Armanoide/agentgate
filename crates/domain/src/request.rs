//! Approval-request storage contract: key, wire format, TTL. The gateway
//! writes requests; the console reads them — the format is pinned here so
//! both ends agree.

use crate::error::CoreError;
use crate::model::{ApprovalRequest, Level};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Lifetime of an open approval request — the operator must answer within it.
pub const REQUEST_TTL: Duration = Duration::from_secs(5 * 60);

/// Store safety TTL — the key's outer bound; an honest `expires_at` must stay ≤ it.
pub const SAFETY_TTL_SECS: u64 = 3600;

/// Storage key of a request's exact scope — one open request per
/// (agent, family, host), the same granularity as a grant.
pub fn request_key(agent: &str, family: &str, target_host: &str) -> String {
    format!("agentgate:request:{agent}:{family}:{target_host}")
}

/// Storage key of the id→scope mapping — the CLI's by-id lookup. It lives
/// exactly as long as the request it points at: deleted on resolution.
pub fn request_id_key(id: &str) -> String {
    format!("agentgate:request-id:{id}")
}

/// Wire schema of a stored request — explicit here so the console parses
/// exactly these fields, independent of how the domain struct evolves.
/// `expires_at` (epoch seconds) is the honest expiry: the request lives
/// inside the store's safety TTL but lapses at `expires_at`.
#[derive(Serialize, Deserialize)]
struct RequestJson<'a> {
    /// Absent on legacy requests created before ids existed.
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<&'a str>,
    agent: &'a str,
    target_host: &'a str,
    family: &'a str,
    level: Level,
    command_raw: &'a str,
    host_key: &'a str,
    expires_at: u64,
    /// Absent on legacy payloads written before the field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created_at: Option<u64>,
}

/// Parse a stored request back — fail-closed: anything malformed is an error.
/// Returns the request plus its expiry (epoch seconds).
pub fn decode_request(value: &str) -> Result<(ApprovalRequest, u64), CoreError> {
    let json: RequestJson = serde_json::from_str(value)
        .map_err(|e| CoreError::RequestStore(format!("request json: {e}")))?;
    Ok((
        ApprovalRequest {
            id: json.id.map(str::to_string),
            agent: json.agent.to_string(),
            target_host: json.target_host.to_string(),
            family: json.family.to_string(),
            level: json.level,
            command_raw: json.command_raw.to_string(),
            host_key: json.host_key.to_string(),
            created_at: json.created_at,
        },
        json.expires_at,
    ))
}

/// Compact JSON of the request (the console parses this).
pub fn encode_request(request: &ApprovalRequest, expires_at: u64) -> String {
    // every field serializes to JSON — expect is a proof, not a risk
    serde_json::to_string(&RequestJson {
        id: request.id.as_deref(),
        agent: &request.agent,
        target_host: &request.target_host,
        family: &request.family,
        level: request.level,
        command_raw: &request.command_raw,
        host_key: &request.host_key,
        expires_at,
        created_at: request.created_at,
    })
    .expect("str fields always serialize")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> ApprovalRequest {
        ApprovalRequest {
            id: None,
            agent: "agent1".into(),
            target_host: "host1".into(),
            family: "docker restart".into(),
            level: Level::LDanger,
            command_raw: "docker restart nginx".into(),
            host_key: "ssh-ed25519 AAAA_TEST host1".into(),
            created_at: None,
        }
    }

    #[test]
    fn key_encodes_exact_scope() {
        assert_eq!(
            request_key("agent1", "docker restart", "host1"),
            "agentgate:request:agent1:docker restart:host1"
        );
    }

    #[test]
    fn id_key_maps_the_by_id_lookup() {
        assert_eq!(
            request_id_key("a7f2-9c3d"),
            "agentgate:request-id:a7f2-9c3d"
        );
    }

    #[test]
    fn decode_roundtrip_with_id() {
        let mut request = request();
        request.id = Some("a7f2-9c3d".into());
        let encoded = encode_request(&request, 1_700_000_300);
        assert!(encoded.starts_with(r#"{"id":"a7f2-9c3d""#), "{encoded}");
        let (decoded, _) = decode_request(&encoded).expect("valid json");
        assert_eq!(decoded.id.as_deref(), Some("a7f2-9c3d"));
    }

    #[test]
    fn decode_tolerates_missing_id_for_legacy_requests() {
        // a request stored before ids existed must still decode — id: None
        let legacy = encode_request(&request(), 1_700_000_300);
        assert!(!legacy.contains("\"id\""), "{legacy}");
        let (decoded, _) = decode_request(&legacy).expect("legacy json must decode");
        assert_eq!(decoded.id, None);
    }

    #[test]
    fn decode_roundtrip() {
        let encoded = encode_request(&request(), 1_700_000_300);
        let (decoded, expires_at) = decode_request(&encoded).expect("valid json");
        assert_eq!(decoded, request());
        assert_eq!(expires_at, 1_700_000_300);
    }

    #[test]
    fn created_at_roundtrips_and_legacy_payload_decodes_to_none() {
        let mut request = request();
        request.created_at = Some(1_700_000_000);
        let encoded = encode_request(&request, 1_700_000_300);
        let (decoded, _) = decode_request(&encoded).expect("valid json");
        assert_eq!(decoded.created_at, Some(1_700_000_000));
        let legacy = r#"{"agent":"agent1","target_host":"host1","family":"docker restart","level":"LDanger","command_raw":"docker restart nginx","host_key":"","expires_at":1700000300}"#;
        let (decoded, _) = decode_request(legacy).expect("legacy json must decode");
        assert_eq!(decoded.created_at, None);
    }

    #[test]
    fn decode_malformed_fails_closed() {
        for bad in [
            "",
            "not json",
            r#"{"agent":"a"}"#,
            r#"{"agent":1,"target_host":"h","family":"f","level":"LDanger","command_raw":"c"}"#,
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
            r#"{"agent":"agent1","target_host":"host1","family":"docker restart","level":"LDanger","command_raw":"docker restart nginx","host_key":"ssh-ed25519 AAAA_TEST host1","expires_at":1700000300}"#
        );
    }
}
