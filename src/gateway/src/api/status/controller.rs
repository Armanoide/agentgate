//! `POST /api/status` controller — the client's approval poll.
use crate::api::shared::{auth::authenticate_request, execution_error, AppState};
use crate::auth::STATUS_NAMESPACE;
use axum::{
    body::Bytes,
    extract::State,
    http::HeaderMap,
    response::{IntoResponse, Json, Response},
};
use engine::classification::classify;
use serde::Serialize;

/// The `/api/status` envelope — the polling client only needs the statut.
#[derive(Serialize)]
struct StatusResponse {
    statut: &'static str,
}

/// `POST /api/status` — the client's approval poll. Same signed body shape as
/// `/api/command` but its own namespace (no cross-endpoint replay), read-only:
/// granted (grant present) > pending (open request) > expired (open but
/// lapsed) > declined (nothing open). Nothing is journaled.
pub(crate) async fn get_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (agent, req) = match authenticate_request(&state, &headers, &body, STATUS_NAMESPACE) {
        Ok(authenticated) => authenticated,
        Err(response) => return response,
    };

    let classification = classify(&req.command);
    // fail-closed like /api/command — a store failure is an error, never "declined"
    match state
        .grants
        .check(&agent, &classification.family, &req.host)
        .await
    {
        Ok(Some(_ttl)) => return Json(StatusResponse { statut: "granted" }).into_response(),
        Ok(None) => {}
        Err(e) => return execution_error("grant check", e),
    }
    match state
        .requests
        .get(&agent, &classification.family, &req.host)
        .await
    {
        Ok(Some((_, false))) => Json(StatusResponse { statut: "pending" }).into_response(),
        Ok(Some((_, true))) => Json(StatusResponse { statut: "expired" }).into_response(),
        Ok(None) => Json(StatusResponse { statut: "declined" }).into_response(),
        Err(e) => execution_error("approval request", e),
    }
}
