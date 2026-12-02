//! The ApprovalRequired flow: close any stale ask, journal the attempt,
//! mint a collision-free id and answer "pending".

use crate::api::shared::{
    append_record, execution_error, json_response, pinned_host_key, AppState, CommandRequest,
    CommandResponse,
};
use axum::response::{IntoResponse, Json, Response};
use engine::classification::Classification;
use engine::error::CoreError;
use engine::model::{ApprovalRequest, CommandStatus, ExitCode};
use engine::request::REQUEST_TTL;

/// A short unique request id — 4+4 hex, what the operator types back.
fn new_request_id() -> String {
    let mut bytes = [0u8; 4];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut bytes);
    format!(
        "{:02x}{:02x}-{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3]
    )
}

/// Attempts to mint a collision-free id before giving up — 4+4 hex collides
/// only by bad luck, and an id that resolves to another scope must never stand.
const ID_COLLISION_RETRIES: u8 = 5;

/// Open (or reuse) the pending approval for this submission and build the
/// "pending" response. `exit_code` is the policy's pending exit code.
pub(crate) async fn open(
    state: &AppState,
    agent: &str,
    req: &CommandRequest,
    classification: &Classification,
    exit_code: i32,
) -> Response {
    let pinned = pinned_host_key(&state.config.hosts, &req.host).unwrap_or("");
    // Stale / host-key-changed guard: the old request is journaled as
    // its honest outcome and closed before the fresh pending flow.
    // Journaling lives in engine::guard — this branch owns the delete
    // policy and the honest error if it cannot close the stale ask.
    let mut stale_delete_failed = false;
    match state
        .requests
        .get(agent, &classification.family, &req.host)
        .await
    {
        Ok(Some((old, expired))) => {
            match engine::guard::journal_stale(state.logs.as_ref(), &old, expired, pinned).await {
                Ok(Some(_action)) => {
                    if let Err(e) = state
                        .requests
                        .delete(&old.agent, &old.family, &old.target_host)
                        .await
                    {
                        // not closed → no fresh pending flow: the client
                        // would wait for an approval that cannot exist; the
                        // request is still open, so its id must stay resolvable
                        tracing::warn!(stage = "approval request", error = %e, "stale request delete failed");
                        stale_delete_failed = true;
                    } else if let Some(id) = &old.id {
                        // the id dies only once the request is really closed —
                        // clear the mapping so dead ids do not linger on the scope
                        if let Err(e) = state.requests.mapping_delete(id).await {
                            tracing::warn!(stage = "request mapping", error = %e, "stale request mapping delete failed");
                        }
                    }
                }
                Ok(None) => {}
                Err(e) => return execution_error("journal", e),
            }
        }
        Ok(None) => {}
        Err(e) => return execution_error("approval request", e),
    }
    if stale_delete_failed {
        return json_response(
            "error",
            None,
            Some("approval request failed to close stale request".to_string()),
            ExitCode::SshError.code(),
        );
    }
    // Journal first: every submission lands in the audit trail even
    // if the request store is down — the attempt is the auditable
    // event. A journaled pending row can outlive a request that never
    // landed; an auditor reads it as an attempt, not an open request.
    if let Err(e) = append_record(
        state,
        agent,
        req,
        classification,
        CommandStatus::Pending,
        None,
    )
    .await
    {
        return execution_error("journal", e);
    }
    // A short id for the operator. Request first (NX dedups the scope),
    // then its mapping. If the id collides with another live request's
    // mapping, close the just-created request and retry with a fresh id —
    // an id that resolves to another scope must never stand.
    let mut pending_id: Option<String> = None;
    for _ in 0..ID_COLLISION_RETRIES {
        let id = new_request_id();
        let request = ApprovalRequest {
            id: Some(id.clone()),
            agent: agent.to_string(),
            target_host: req.host.clone(),
            family: classification.family.clone(),
            level: classification.level,
            command_raw: req.command.clone(),
            host_key: pinned.to_string(),
        };
        match state.requests.create(&request, REQUEST_TTL).await {
            Ok(true) => {
                match state
                    .requests
                    .mapping_create(&id, agent, &classification.family, &req.host)
                    .await
                {
                    Ok(true) => {
                        pending_id = Some(id);
                        break;
                    }
                    Ok(false) => {
                        tracing::warn!("request id collision — regenerating");
                        if let Err(e) = state
                            .requests
                            .delete(agent, &classification.family, &req.host)
                            .await
                        {
                            return execution_error("approval request", e);
                        }
                    }
                    Err(e) => return execution_error("approval request", e),
                }
            }
            Ok(false) => {
                // dedup: the open request's id is the answer — no second
                // request, no new mapping, no overwrite. A store failure
                // is an error, never a pending answer stripped of its id.
                match state
                    .requests
                    .get(agent, &classification.family, &req.host)
                    .await
                {
                    Ok(Some((open, _))) => pending_id = open.id,
                    Ok(None) => {}
                    Err(e) => return execution_error("approval request", e),
                }
                break;
            }
            Err(e) => return execution_error("approval request", e),
        }
    }
    let Some(pending_id) = pending_id else {
        // every id collided and each fresh request was closed again —
        // nothing is open, so answering "pending" would be a lie
        return execution_error(
            "approval request",
            CoreError::RequestStore(format!(
                "no unique request id after {ID_COLLISION_RETRIES} attempts"
            )),
        );
    };
    Json(CommandResponse {
        statut: "pending",
        sortie: None,
        raison: None,
        code_retour: exit_code,
        id: Some(pending_id),
    })
    .into_response()
}
