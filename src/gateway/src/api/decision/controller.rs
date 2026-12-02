//! `POST /api/decision` controller — resolve the id to its scope, guard the pin,
//! run the engine's approve/deny flow. Clients never touch the stores.

use super::auth::{authenticate_decision_request, decision_response, STORE_FAILURE_CODE};
use crate::api::shared::{pinned_host_key, AppState};
use axum::{body::Bytes, extract::State, http::HeaderMap, response::Response};
use engine::decisions::{run_approve, run_deny, ApproveArgs, ApproveError, DenyArgs};
use engine::model::ExitCode;
use engine::wire::DecisionKind;

pub(crate) async fn decide_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (_agent, req) = match authenticate_decision_request(&state, &headers, &body) {
        Ok(authenticated) => authenticated,
        Err(response) => return response,
    };

    // The operator identity is mandatory before any store touch — a decision
    // with no name to journal is not a decision.
    if req.decided_by.trim().is_empty() {
        return decision_response(
            "refused",
            Some("missing operator identity".into()),
            ExitCode::Refused.code(),
        );
    }

    // Resolve the id to its scope — an unknown or dead id resolves to nothing.
    let (agent, family, host) = match state.requests.mapping_get(&req.id).await {
        Ok(Some(scope)) => scope,
        Ok(None) => {
            return decision_response(
                "refused",
                Some("unknown request id — no open request".into()),
                ExitCode::Refused.code(),
            )
        }
        Err(e) => return decision_response("refused", Some(e.to_string()), STORE_FAILURE_CODE),
    };

    // Re-read the open request — its id must still be the one answered, so a
    // lingering mapping to a re-opened scope cannot decide the new request;
    // expiry and the host pin are judged by the guard inside run_approve/deny.
    match state.requests.get(&agent, &family, &host).await {
        Ok(Some((request, _))) => {
            if request.id.as_deref() != Some(req.id.as_str()) {
                return decision_response(
                    "refused",
                    Some("request id no longer open — resubmit".into()),
                    ExitCode::Refused.code(),
                );
            }
        }
        Ok(None) => {
            return decision_response(
                "refused",
                Some("no open request".into()),
                ExitCode::Refused.code(),
            )
        }
        Err(e) => return decision_response("refused", Some(e.to_string()), STORE_FAILURE_CODE),
    }

    let current_pin = pinned_host_key(&state.config.hosts, &host).unwrap_or("");
    if current_pin.is_empty() {
        return decision_response(
            "refused",
            Some(format!("host {host} not pinned in config — refusing")),
            ExitCode::Refused.code(),
        );
    }

    match req.decision {
        DecisionKind::Approve => {
            let args = ApproveArgs {
                agent,
                family,
                host,
            };
            match run_approve(
                &*state.requests,
                &*state.grants,
                &*state.logs,
                &args,
                current_pin,
                &req.decided_by,
            )
            .await
            {
                Ok(()) => decision_response("granted", None, 0),
                Err(error) => decision_failure(error),
            }
        }
        DecisionKind::Deny => {
            // fail-closed: a denial without a real motif is not a decision — the
            // gate holds whether the reason is absent or blank, same message either way
            let reason = match req.reason.as_deref() {
                Some(r) if !r.trim().is_empty() => r.to_string(),
                _ => {
                    return decision_response(
                        "refused",
                        Some("deny requires a reason".into()),
                        ExitCode::Refused.code(),
                    )
                }
            };
            let args = DenyArgs {
                agent,
                family,
                host,
                reason,
            };
            match run_deny(
                &*state.requests,
                &*state.logs,
                &args,
                current_pin,
                &req.decided_by,
            )
            .await
            {
                // the envelope carries the motif, not run_deny's echo line
                Ok(()) => decision_response("denied", req.reason, 0),
                Err(error) => decision_failure(error),
            }
        }
    }
}

/// Honest mapping of the engine's error to a statut — classified by variant,
/// never by message text: stale → "expired", refusal → "refused", a backend
/// store failure → "refused" + code 9 (nothing was reliably placed).
fn decision_failure(error: ApproveError) -> Response {
    match &error {
        ApproveError::Expired(_) => {
            decision_response("expired", Some(error.message()), ExitCode::Refused.code())
        }
        ApproveError::Refused(_) => {
            decision_response("refused", Some(error.message()), ExitCode::Refused.code())
        }
        ApproveError::Store(_) => {
            decision_response("refused", Some(error.message()), STORE_FAILURE_CODE)
        }
    }
}
