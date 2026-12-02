//! Transport for `POST /api/decision`: authenticate, call the application
//! service, map its outcome to the envelope. Clients never touch the stores.

use super::auth::{authenticate_decision_request, decision_response};
use crate::api::shared::AppState;
use application::decision::{self, DecisionDeps, DecisionOutcome};
use axum::{body::Bytes, extract::State, http::HeaderMap, response::Response};
use domain::model::ExitCode;

pub(crate) async fn decide_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (_agent, req) = match authenticate_decision_request(&state, &headers, &body) {
        Ok(authenticated) => authenticated,
        Err(response) => return response,
    };

    let deps = DecisionDeps {
        requests: &*state.requests,
        grants: &*state.grants,
        logs: &*state.logs,
        config: &state.config,
    };
    match decision::execute(&deps, &req).await {
        DecisionOutcome::Granted => decision_response("granted", None, 0),
        DecisionOutcome::Denied { raison } => decision_response("denied", raison, 0),
        DecisionOutcome::Expired { raison } => {
            decision_response("expired", Some(raison), ExitCode::Refused.code())
        }
        DecisionOutcome::Refused { raison, code } => {
            decision_response("refused", Some(raison), code)
        }
    }
}
