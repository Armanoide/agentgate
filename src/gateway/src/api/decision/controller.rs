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
    let mut req = match authenticate_decision_request(&state, &headers, &body) {
        Ok(authenticated) => authenticated,
        Err(response) => return response,
    };
    // the authenticated operator identity wins over whatever the signed body claimed
    req.decided_by = state.config.operator_name.clone();

    let deps = DecisionDeps {
        requests: &*state.requests,
        grants: &*state.grants,
        logs: &*state.logs,
        config: &state.config,
    };
    let outcome = decision::execute(&deps, &req).await;
    state.chain_cache.invalidate();
    // queue membership may have changed — wake SSE watchers
    let _ = state.queue_tx.send(());
    match outcome {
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
