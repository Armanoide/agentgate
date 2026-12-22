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
