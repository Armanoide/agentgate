//! Transport for `POST /api/command`: authenticate, call the application
//! service, map its outcome to the HTTP envelope. No flow logic here.

use crate::api::shared::{
    auth::authenticate_request, execution_error, json_response, pending_response, AppState,
};
use crate::auth::AUTH_NAMESPACE;
use application::command::{self, CommandDeps, CommandOutcome, SubmitRequest};
use axum::{body::Bytes, extract::State, http::HeaderMap, response::Response};
use domain::model::ExitCode;

pub(crate) async fn submit_command(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (agent, req) = match authenticate_request(&state, &headers, &body, AUTH_NAMESPACE) {
        Ok(authenticated) => authenticated,
        Err(response) => return response,
    };

    let deps = CommandDeps {
        creds: &*state.creds,
        targets: &*state.targets,
        logs: &*state.logs,
        grants: &*state.grants,
        requests: &*state.requests,
        signer: &*state.signer,
        config: &state.config,
    };
    let submit = SubmitRequest {
        agent: &agent,
        command: &req.command,
        host: &req.host,
        user: &req.user,
    };
    let outcome = command::execute(&deps, submit).await;
    state.chain_cache.invalidate();
    // queue membership may have changed — wake SSE watchers
    let _ = state.queue_tx.send(());
    match outcome {
        CommandOutcome::Executed { sortie, exit_code } => {
            json_response("executed", Some(sortie), None, exit_code)
        }
        CommandOutcome::Refused { raison, exit_code } => {
            json_response("refused", None, Some(raison.to_string()), exit_code)
        }
        CommandOutcome::ApprovalRequired { id, exit_code } => pending_response(id, exit_code),
        CommandOutcome::StaleCloseFailed => json_response(
            "error",
            None,
            Some("approval request failed to close stale request".to_string()),
            ExitCode::SshError.code(),
        ),
        CommandOutcome::ExecutionFailed { stage, error } => execution_error(stage, error),
    }
}
