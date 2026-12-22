use super::super::session::Operator;
use super::{ClassifyRequest, DecideBody};
use crate::api::shared::AppState;
use application::decision::{execute, DecisionDeps, DecisionOutcome};
use axum::{
    extract::{Extension, Json, State},
    response::{IntoResponse, Response},
};
use domain::classification::classify;
use domain::wire::DecisionRequest;
use serde_json::json;
use std::time::{SystemTime, UNIX_EPOCH};

/// `POST /api/console/classify` — dry-run of the pure domain classifier for the
/// Policies tab: read-only, no store touched, the session is the only guard.
pub(in super::super) async fn classify_command(Json(body): Json<ClassifyRequest>) -> Response {
    let classification = classify(&body.command);
    Json(json!({
        "level": classification.level,
        "family": classification.family,
    }))
    .into_response()
}

/// `POST /api/console/decide` — the console's approve/deny, running through the
/// same guarded `decision::execute` as `/api/decision`. Legit outcomes are
/// all HTTP 200; the `statut` carries the verdict.
pub(in super::super) async fn decide(
    State(state): State<AppState>,
    Extension(operator): Extension<Operator>,
    Json(input): Json<DecideBody>,
) -> Response {
    let request = DecisionRequest {
        id: input.id,
        decision: input.kind,
        decided_by: operator.0,
        reason: input.reason,
        // freshness is checked by the signed /api/decision handler only —
        // execute itself ignores ts; the console session is the guard here
        ts: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    };
    let deps = DecisionDeps {
        requests: &*state.requests,
        grants: &*state.grants,
        logs: &*state.logs,
        config: &state.config,
    };
    let outcome = execute(&deps, &request).await;
    state.chain_cache.invalidate();
    // the queue changed (closed or refused) — wake SSE watchers
    let _ = state.queue_tx.send(());
    match outcome {
        DecisionOutcome::Granted => Json(json!({"statut": "granted"})).into_response(),
        DecisionOutcome::Denied { raison } => {
            Json(json!({"statut": "denied", "raison": raison})).into_response()
        }
        DecisionOutcome::Expired { raison } => {
            Json(json!({"statut": "expired", "raison": raison})).into_response()
        }
        DecisionOutcome::Refused { raison, .. } => {
            Json(json!({"statut": "refused", "raison": raison})).into_response()
        }
    }
}
