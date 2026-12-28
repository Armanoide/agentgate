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
        let message = refusal.message();
        let status = match refusal {
            OperatorRefusal::Missing => StatusCode::UNAUTHORIZED,
            OperatorRefusal::NotConfigured | OperatorRefusal::Mismatch => StatusCode::FORBIDDEN,
        };
        tracing::warn!(message, "policy request refused");
        return (status, message).into_response();
    }
    let Some(host) = query
        .get("host")
        .map(|host| host.trim())
        .filter(|host| !host.is_empty())
    else {
        return (StatusCode::BAD_REQUEST, "missing host parameter").into_response();
    };
    if !state.config.hosts.iter().any(|h| h.host.as_str() == host) {
        return (StatusCode::NOT_FOUND, "unknown host").into_response();
    }
    let mut operations: Vec<String> = state
        .config
        .agents
        .iter()
        .filter(|agent| agent.allowed_hosts.iter().any(|h| h.as_str() == host))
        .flat_map(|agent| agent.allowed_operations.iter().cloned())
        .collect();
    operations.sort();
    operations.dedup();
    Json(PolicyResponse {
        host: host.to_string(),
        operations,
    })
    .into_response()
}
