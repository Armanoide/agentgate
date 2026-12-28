//! The agent→gateway wire contract: the signing namespaces and the signed bodies.

pub const AUTH_NAMESPACE: &str = "agentgate-auth";
pub const STATUS_NAMESPACE: &str = "agentgate-status";
pub const DECISION_NAMESPACE: &str = "agentgate-decision";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SignedBody {
    pub command: String,
    pub host: String,
    pub user: String,
    pub ts: u64,
}

/// The gateway→agent response envelope: `statut` is the gateway outcome
/// (executed/refused/pending/error), `code_retour` the command outcome — target
/// exit code when executed, semantic 6/7/9 on gateway-level outcomes; a target
/// exiting 6/7/9 is told apart by `statut`. `id` rides on pending answers.
/// `code_retour` is required: a malformed envelope must not silently parse as
/// exit code 0.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CommandResponse {
    pub statut: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sortie: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raison: Option<String>,
    pub code_retour: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

/// The operator's round-2 decision — lowercase on the wire; an unknown value
/// is a parse error, never a silent default (fail-closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DecisionKind {
    Approve,
    Deny,
}

/// `POST /api/decision` body — the request id is the only scope form; the
/// gateway resolves it against the open request, the client never does.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DecisionRequest {
    pub id: String,
    pub decision: DecisionKind,
    pub decided_by: String,
    pub reason: Option<String>,
    /// Unix seconds embedded in the signed body — same freshness proof as `/api/command`.
    pub ts: u64,
}

/// The gateway's answer to `/api/decision` — `statut` is granted/denied/expired/
/// refused; `code_retour` is required: a malformed envelope must not parse as 0.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DecisionResponse {
    pub statut: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raison: Option<String>,
    pub code_retour: i32,
}

/// `GET /api/policy` answer — the host's allowed operations, sorted and deduped.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PolicyResponse {
    pub host: String,
    pub operations: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_kind_is_lowercase_on_the_wire() {
        assert_eq!(
            serde_json::to_string(&DecisionKind::Approve).unwrap(),
            "\"approve\""
        );
        assert_eq!(
            serde_json::to_string(&DecisionKind::Deny).unwrap(),
            "\"deny\""
        );
    }

    #[test]
    fn unknown_decision_kind_fails_closed() {
        let err = serde_json::from_str::<DecisionRequest>(
            r#"{"id":"a7f2-9c3d","decision":"maybe","decided_by":"ops","ts":1}"#,
        )
        .expect_err("unknown decision must not parse");
        let _ = err;
    }

    #[test]
    fn decision_request_roundtrip_without_reason() {
        let json = r#"{"id":"a7f2-9c3d","decision":"approve","decided_by":"ops","ts":1750000000}"#;
        let parsed: DecisionRequest = serde_json::from_str(json).expect("valid body");
        assert_eq!(parsed.id, "a7f2-9c3d");
        assert_eq!(parsed.decision, DecisionKind::Approve);
        assert_eq!(parsed.reason, None);
    }

    #[test]
    fn policy_response_roundtrips_host_and_operations() {
        let parsed: PolicyResponse =
            serde_json::from_str(r#"{"host":"host1","operations":["restart docker nginx"]}"#)
                .expect("valid policy response");
        assert_eq!(parsed.host, "host1");
        assert_eq!(parsed.operations, ["restart docker nginx"]);
    }

    #[test]
    fn decision_response_shape_carries_statut_and_code_only_when_no_raison() {
        let encoded = serde_json::to_string(&DecisionResponse {
            statut: "granted".into(),
            raison: None,
            code_retour: 0,
        })
        .expect("serializes");
        assert_eq!(encoded, r#"{"statut":"granted","code_retour":0}"#);
        let parsed: DecisionResponse =
            serde_json::from_str(r#"{"statut":"expired","raison":"gone","code_retour":6}"#)
                .expect("valid envelope");
        assert_eq!(parsed.raison.as_deref(), Some("gone"));
    }
}
