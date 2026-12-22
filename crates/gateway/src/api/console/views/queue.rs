use super::super::session::authenticated_username;
use super::super::store_error;
use super::RevokeGrantRequest;
use crate::api::shared::AppState;
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Json, Response,
    },
};
use domain::model::ApprovalRequest;
use serde_json::{json, Value};
use std::time::Duration;

/// The queue payload shared by `/queue` and the `/events` frames — one place
/// decides which fields the console sees.
fn queue_json(requests: Vec<(ApprovalRequest, u64)>) -> Value {
    let rows: Vec<_> = requests
        .into_iter()
        .map(|(r, expires_at)| {
            json!({
                "id": r.id,
                "agent": r.agent,
                "command_raw": r.command_raw,
                "target_host": r.target_host,
                "level": r.level,
                "created_at": r.created_at,
                "expires_at": expires_at,
            })
        })
        .collect();
    json!({ "requests": rows })
}

/// `GET /api/console/queue` — every live approval request for the operator view.
pub(in super::super) async fn list_queue(State(state): State<AppState>) -> Response {
    match state.requests.list().await {
        Ok(requests) => Json(queue_json(requests)).into_response(),
        Err(e) => store_error("queue", e),
    }
}

/// `GET /api/console/grants` — every live grant for the operator view.
pub(in super::super) async fn list_grants(State(state): State<AppState>) -> Response {
    match state.grants.list().await {
        Ok(grants) => {
            let rows: Vec<_> = grants
                .into_iter()
                .map(|(g, remaining)| {
                    json!({
                        "agent": g.agent,
                        "family": g.family,
                        "target_host": g.target_host,
                        "remaining_sec": remaining.as_secs(),
                    })
                })
                .collect();
            Json(json!({ "grants": rows })).into_response()
        }
        Err(e) => store_error("grants", e),
    }
}

/// `POST /api/console/grants/revoke` — delete a grant of exact scope; an
/// unknown scope is an honest 404, the console refreshes either way.
pub(in super::super) async fn revoke_grant(
    State(state): State<AppState>,
    Json(body): Json<RevokeGrantRequest>,
) -> Response {
    match state
        .grants
        .revoke(&body.agent, &body.family, &body.target_host)
        .await
    {
        Ok(true) => Json(json!({"revoked": true})).into_response(),
        #[rustfmt::skip]
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "not found"})),
        )
            .into_response(),
        Err(e) => store_error("grants", e),
    }
}

/// `GET /api/console/events` — SSE queue pushes: a snapshot on connect, then
/// one frame per queue bump or keep-alive tick. The session is revalidated
/// every cycle, so a logout or expiry ends the stream; store failures skip a
/// frame rather than kill it.
pub(in super::super) async fn events(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let mut rx = state.queue_tx.subscribe();
    let stream = async_stream::stream! {
        // first tick fires immediately → snapshot on connect
        let mut ticker = tokio::time::interval(Duration::from_secs(10));
        loop {
            tokio::select! {
                _ = rx.recv() => {}
                _ = ticker.tick() => {}
            }
            if authenticated_username(&state, &headers).await.is_none() {
                return;
            }
            match state.requests.list().await {
                Ok(requests) => match Event::default().json_data(queue_json(requests)) {
                    Ok(ev) => yield Ok::<_, std::convert::Infallible>(ev),
                    Err(_) => continue,
                },
                Err(e) => {
                    tracing::warn!(error = %e, "events: queue relist failed — skip frame");
                    continue;
                }
            }
        }
    };
    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(10)))
        .into_response()
}
