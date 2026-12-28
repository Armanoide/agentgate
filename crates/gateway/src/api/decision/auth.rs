//! The `/api/decision` gate and envelope — decision-only, not shared with the
//! agent endpoints (its own namespace, its own statut vocabulary).

use crate::api::shared::{
    auth::{authenticate_operator, fresh_enough, OperatorRefusal},
    AppState,
};
use crate::auth::{authenticate, DECISION_NAMESPACE};
use axum::{
    http::HeaderMap,
    response::{IntoResponse, Json, Response},
};
use domain::model::ExitCode;
use domain::wire::{DecisionRequest, DecisionResponse};

/// The `/api/decision` gate: signature under DECISION_NAMESPACE (a `/api/command`
/// capture must not replay here) + body + the same freshness window + the
/// operator token (human boundary — the agent signature proves transport only).
#[allow(clippy::result_large_err)]
pub(crate) fn authenticate_decision_request(
    state: &AppState,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<DecisionRequest, Response> {
    let signature_header = headers
        .get("X-Agent-Signature")
        .and_then(|value| value.to_str().ok());

    if let Err(reason) = authenticate(&state.keys, body, signature_header, DECISION_NAMESPACE) {
        tracing::warn!(reason, "decision signature auth refused");
        return Err(decision_response(
            "refused",
            Some(reason),
            ExitCode::Refused.code(),
        ));
    }

    let req: DecisionRequest = match serde_json::from_slice(body) {
        Ok(req) => req,
        Err(_) => {
            return Err(decision_response(
                "refused",
                Some("malformed request body".into()),
                ExitCode::Refused.code(),
            ));
        }
    };

    if !fresh_enough(req.ts) {
        return Err(decision_response(
            "refused",
            Some("stale timestamp".into()),
            ExitCode::Refused.code(),
        ));
    }
    if let Err(refusal) = authenticate_operator(state, headers) {
        let reason = match refusal {
            OperatorRefusal::NotConfigured => {
                tracing::warn!("decision refused: operator authentication not configured");
                "operator authentication not configured"
            }
            OperatorRefusal::Missing => {
                tracing::warn!("decision refused: missing operator token header");
                "operator token required"
            }
            OperatorRefusal::Mismatch => {
                tracing::warn!("decision refused: operator token mismatch");
                "operator token refused"
            }
        };
        return Err(decision_response(
            "refused",
            Some(reason.into()),
            ExitCode::Refused.code(),
        ));
    }

    Ok(req)
}

/// The `/api/decision` envelope — `statut` is granted/denied/expired/refused.
pub(crate) fn decision_response(
    statut: &str,
    raison: Option<String>,
    code_retour: i32,
) -> Response {
    Json(DecisionResponse {
        statut: statut.to_string(),
        raison,
        code_retour,
    })
    .into_response()
}
