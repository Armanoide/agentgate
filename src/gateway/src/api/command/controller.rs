//! Submission flow: auth → grant check → policy eval → dispatch. The
//! ApprovalRequired branch lives in `pending`.

use super::pending;
use crate::api::shared::{
    append_record, auth::authenticate_request, execution_error, json_response, AppState,
};
use crate::api::ssh::{execute_and_journal, execute_granted};
use crate::auth::AUTH_NAMESPACE;
use axum::{body::Bytes, extract::State, http::HeaderMap, response::Response};
use engine::classification::classify;
use engine::model::{CommandStatus, Level};
use engine::policy::{Decision, PolicyCheck, Refusal};

pub(crate) async fn submit_command(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (agent, req) = match authenticate_request(&state, &headers, &body, AUTH_NAMESPACE) {
        Ok(authenticated) => authenticated,
        Err(response) => return response,
    };

    let classification = classify(&req.command);
    // L1 never needs a grant. L2/L3 read the store: a Redis failure is
    // fail-closed — the command must not degrade to "no grant" silently.
    let grant_ttl = if classification.level == Level::L1 {
        None
    } else {
        match state
            .grants
            .check(&agent, &classification.family, &req.host)
            .await
        {
            Ok(Some(ttl)) => Some(ttl),
            Ok(None) => None,
            Err(e) => {
                if let Err(journal_err) = append_record(
                    &state,
                    &agent,
                    &req,
                    &classification,
                    CommandStatus::Denied,
                    None,
                )
                .await
                {
                    tracing::warn!(stage = "journal", error = %journal_err, "audit row for grant-check failure failed");
                }
                return execution_error("grant check", e);
            }
        }
    };
    let has_grant = grant_ttl.is_some();
    let decision = state.config.evaluate(&PolicyCheck {
        agent: &agent,
        target_host: &req.host,
        family: &classification.family,
        command: &req.command,
        level: classification.level,
        has_grant,
        // the auth signature proves identity, not approval — no signer signature yet
        has_signature: false,
    });

    match &decision {
        Decision::Execute => {
            if classification.level == Level::L1 {
                execute_and_journal(&state, &agent, &req, &classification, None).await
            } else {
                execute_granted(&state, &agent, &req, &classification, grant_ttl).await
            }
        }
        Decision::ApprovalRequired => {
            pending::open(
                &state,
                &agent,
                &req,
                &classification,
                decision.exit_code().code(),
            )
            .await
        }
        Decision::Refused(reason) => {
            let raison = match reason {
                Refusal::NotAuthorized => "agent not authorized on (host, family)",
                Refusal::Forbidden => "forbidden pattern or blacklisted family",
            };
            match append_record(
                &state,
                &agent,
                &req,
                &classification,
                CommandStatus::Denied,
                None,
            )
            .await
            {
                Ok(()) => json_response(
                    "refused",
                    None,
                    Some(raison.to_string()),
                    decision.exit_code().code(),
                ),
                Err(e) => execution_error("journal", e),
            }
        }
    }
}
