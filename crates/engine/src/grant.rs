//! Grant coverage: a command is covered when its (agent, family, host) scope
//! matches an unexpired grant. Pure logic — expiry is judged by the caller's
//! clock, matching by this module.

use crate::error::CoreError;
use crate::model::Grant;
use serde::{Deserialize, Serialize};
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

/// Storage key of a grant's exact scope — the shared contract: the store
/// writes it, the signer reads it. Family may contain spaces (legal in a
/// Redis key); scope is exact, so no collision handling is needed.
pub fn grant_key(agent: &str, family: &str, target_host: &str) -> String {
    format!("agentgate:grant:{agent}:{family}:{target_host}")
}

/// Wire schema of a stored grant — explicit here so the signer parses exactly
/// these fields, independent of how the domain struct evolves.
#[derive(Serialize, Deserialize)]
struct GrantJson<'a> {
    agent: &'a str,
    family: &'a str,
    target_host: &'a str,
}

/// Compact JSON of the grant scope (the signer parses this).
pub fn encode_grant(grant: &Grant) -> String {
    // str fields cannot fail to serialize — expect is a proof, not a risk
    serde_json::to_string(&GrantJson {
        agent: &grant.agent,
        family: &grant.family,
        target_host: &grant.target_host,
    })
    .expect("str fields always serialize")
}

/// Parse a stored grant back — fail-closed: anything malformed is an error.
pub fn decode_grant(value: &str) -> Result<Grant, CoreError> {
    let json: GrantJson = serde_json::from_str(value)
        .map_err(|e| CoreError::GrantStore(format!("grant json: {e}")))?;
    Ok(Grant {
        agent: json.agent.to_string(),
        family: json.family.to_string(),
        target_host: json.target_host.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant() -> Grant {
        Grant {
            agent: "harnessA".into(),
            family: "docker restart".into(),
            target_host: "machineA".into(),
        }
    }

    #[test]
    fn key_encodes_exact_scope() {
        assert_eq!(
            grant_key("harnessA", "docker restart", "machineA"),
            "agentgate:grant:harnessA:docker restart:machineA"
        );
    }

    #[test]
    fn encode_is_compact_scope_json_in_fixed_field_order() {
        assert_eq!(
            encode_grant(&grant()),
            r#"{"agent":"harnessA","family":"docker restart","target_host":"machineA"}"#
        );
    }

    #[test]
    fn encode_decode_roundtrip() {
        let g = grant();
        assert_eq!(decode_grant(&encode_grant(&g)).expect("valid json"), g);
    }

    #[test]
    fn malformed_or_partial_json_fails_closed() {
        for bad in [
            "",
            "not json",
            r#"{"agent":"a"}"#,
            r#"{"agent":1,"family":"f","target_host":"h"}"#,
        ] {
            assert!(
                matches!(decode_grant(bad), Err(CoreError::GrantStore(_))),
                "{bad:?} must be refused"
            );
        }
    }
}
