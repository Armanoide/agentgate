//! The `/api/decision` gate and envelope — decision-only, not shared with the
//! agent endpoints (its own namespace, its own statut vocabulary).

use crate::api::shared::{auth::fresh_enough, AppState};
use crate::auth::{authenticate, DECISION_NAMESPACE};
use axum::{
    http::HeaderMap,
    response::{IntoResponse, Json, Response},
};
use engine::model::ExitCode;
use engine::wire::{DecisionRequest, DecisionResponse};

/// Wire code for a backend store failure on `/api/decision` — the front exits 9 and
/// warns that nothing was reliably placed (a grant may be live); distinct from a
/// policy refusal (6).
pub(crate) const STORE_FAILURE_CODE: i32 = 9;

/// The `/api/decision` gate: signature under DECISION_NAMESPACE (a `/api/command`
/// capture must not replay here) + body + the same freshness window.
#[allow(clippy::result_large_err)]
pub(crate) fn authenticate_decision_request(
    state: &AppState,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(String, DecisionRequest), Response> {
    let signature_header = headers
        .get("X-Agent-Signature")
        .and_then(|value| value.to_str().ok());

    let agent = match authenticate(&state.keys, body, signature_header, DECISION_NAMESPACE) {
        Ok(agent) => agent,
        Err(reason) => {
            tracing::warn!(reason, "decision signature auth refused");
            return Err(decision_response(
                "refused",
                Some(reason),
                ExitCode::Refused.code(),
            ));
        }
    };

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
    Ok((agent, req))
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
