//! The `/api/decision` gate and envelope — decision-only, not shared with the
//! agent endpoints (its own namespace, its own statut vocabulary).

use crate::api::shared::{auth::fresh_enough, AppState};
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
    // shortcut: token file is read per request so rotation needs no restart; a blocking read is fine for low-frequency operator calls — cache or async I/O if decisions become hot.
    let configured = match state.config.operator_token_file.as_deref() {
        Some(path) => std::fs::read_to_string(path)
            .ok()
            .map(|token| token.trim().to_string())
            .filter(|token| !token.is_empty()),
        None => None,
    };
    let Some(configured) = configured else {
        tracing::warn!("decision refused: operator authentication not configured");
        return Err(decision_response(
            "refused",
            Some("operator authentication not configured".into()),
            ExitCode::Refused.code(),
        ));
    };

    let Some(presented) = headers
        .get("X-Operator-Token")
        .and_then(|value| value.to_str().ok())
    else {
        tracing::warn!("decision refused: missing operator token header");
        return Err(decision_response(
            "refused",
            Some("operator token required".into()),
            ExitCode::Refused.code(),
        ));
    };

    if !constant_time_eq(presented.as_bytes(), configured.as_bytes()) {
        tracing::warn!("decision refused: operator token mismatch");
        return Err(decision_response(
            "refused",
            Some("operator token refused".into()),
            ExitCode::Refused.code(),
        ));
    }

    Ok(req)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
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
