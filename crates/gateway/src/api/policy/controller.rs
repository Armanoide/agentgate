//! Transport for `GET /api/policy`: operator token gate, host lookup, union of
//! the agents' `allowed_operations` for that host.

use crate::api::shared::{
    auth::{authenticate_operator, OperatorRefusal},
    AppState,
};
use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use domain::wire::PolicyResponse;
use std::collections::HashMap;

pub(crate) async fn get_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Err(refusal) = authenticate_operator(&state, &headers) {
        let (status, message) = match refusal {
            OperatorRefusal::NotConfigured => (
                StatusCode::FORBIDDEN,
                "operator authentication not configured",
            ),
            OperatorRefusal::Missing => (StatusCode::UNAUTHORIZED, "operator token required"),
            OperatorRefusal::Mismatch => (StatusCode::FORBIDDEN, "operator token refused"),
        };
        tracing::warn!(message, "policy request refused");
        return (status, message).into_response();
    }
    let Some(host) = query.get("host").filter(|host| !host.trim().is_empty()) else {
        return (StatusCode::BAD_REQUEST, "missing host parameter").into_response();
    };
    if !state.config.hosts.iter().any(|h| h.host == *host) {
        return (StatusCode::NOT_FOUND, "unknown host").into_response();
    }
    let mut operations: Vec<String> = state
        .config
        .agents
        .iter()
        .filter(|agent| agent.allowed_hosts.iter().any(|h| h == host))
        .flat_map(|agent| agent.allowed_operations.iter().cloned())
        .collect();
    operations.sort();
    operations.dedup();
    Json(PolicyResponse {
        host: host.clone(),
        operations,
    })
    .into_response()
}
