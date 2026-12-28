//! The signed-body gate shared by `/api/command` and `/api/status`,
//! plus the freshness check `/api/decision` reuses.

use super::{json_response, AppState, CommandRequest};
use crate::auth::authenticate;
use axum::{
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Json, Response},
};
use domain::model::ExitCode;
use domain::wire::CommandResponse;
use std::time::{SystemTime, UNIX_EPOCH};

/// Acceptable clock skew / replay window for the signed `ts`.
const AUTH_TIMESTAMP_WINDOW: u64 = 300;

/// The signed-body freshness window — one clock check shared by every
/// endpoint, so `/api/status` and `/api/decision` behave exactly like `/api/command`.
pub(crate) fn fresh_enough(signed_ts: u64) -> bool {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    now.abs_diff(signed_ts) <= AUTH_TIMESTAMP_WINDOW
}

/// The signed-body gate both agent endpoints run before touching a store:
/// signature (under the endpoint's own namespace), body, freshness window.
/// An `Err` is the honest response, already built.
// shortcut: axum's Response is 128 bytes by design — box the Err if this gate grows
#[allow(clippy::result_large_err)]
pub(crate) fn authenticate_request(
    state: &AppState,
    headers: &HeaderMap,
    body: &[u8],
    namespace: &str,
) -> Result<(String, CommandRequest), Response> {
    let signature_header = headers
        .get("X-Agent-Signature")
        .and_then(|value| value.to_str().ok());

    let agent = match authenticate(&state.keys, body, signature_header, namespace) {
        Ok(agent) => agent,
        Err(reason) => {
            // No truthful identity — the request is not journaled.
            tracing::warn!(reason, "signature auth refused");
            return Err(json_response(
                "refused",
                None,
                Some(reason),
                ExitCode::Refused.code(),
            ));
        }
    };

    let req: CommandRequest = match serde_json::from_slice(body) {
        Ok(req) => req,
        Err(_) => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(CommandResponse {
                    statut: "error".to_string(),
                    sortie: None,
                    raison: Some("malformed request body".into()),
                    code_retour: ExitCode::Refused.code(),
                    id: None,
                }),
            )
                .into_response());
        }
    };

    let Some(signed_ts) = req.ts else {
        return Err(json_response(
            "refused",
            None,
            Some("missing timestamp".into()),
            ExitCode::Refused.code(),
        ));
    };
    if !fresh_enough(signed_ts) {
        return Err(json_response(
            "refused",
            None,
            Some("stale timestamp".into()),
            ExitCode::Refused.code(),
        ));
    }
    Ok((agent, req))
}

/// Why the operator token gate refused — each caller maps it to its own envelope.
pub(crate) enum OperatorRefusal {
    NotConfigured,
    Missing,
    Mismatch,
}

impl OperatorRefusal {
    pub(crate) fn message(&self) -> &'static str {
        match self {
            Self::NotConfigured => "operator authentication not configured",
            Self::Missing => "operator token required",
            Self::Mismatch => "operator token refused",
        }
    }
}

/// Operator token gate shared by `/api/decision` and `/api/policy`: file read per
/// request, trimmed, non-empty, constant-time compare against `X-Operator-Token`.
pub(crate) fn authenticate_operator(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(), OperatorRefusal> {
    // shortcut: token file is read per request so rotation needs no restart; a blocking read is fine for low-frequency operator calls — cache or async I/O if decisions become hot.
    let configured = match state.config.operator_token_file.as_deref() {
        Some(path) => std::fs::read_to_string(path)
            .ok()
            .map(|token| token.trim().to_string())
            .filter(|token| !token.is_empty()),
        None => None,
    };
    let Some(configured) = configured else {
        return Err(OperatorRefusal::NotConfigured);
    };
    let Some(presented) = headers
        .get("X-Operator-Token")
        .and_then(|value| value.to_str().ok())
    else {
        return Err(OperatorRefusal::Missing);
    };
    if !constant_time_eq(presented.as_bytes(), configured.as_bytes()) {
        return Err(OperatorRefusal::Mismatch);
    }
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
