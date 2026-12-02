//! The granted L2/L3 path: bind the signer to the pinned host key, then
//! execute and journal with an auto-grant decision row.

use super::execute_and_journal;
use crate::api::shared::{
    append_record, execution_error, pinned_host_key, AppState, CommandRequest, CommandResponse,
};
use axum::{
    http::StatusCode,
    response::{IntoResponse, Json, Response},
};
use engine::classification::Classification;
use engine::error::CoreError;
use engine::model::{CommandStatus, DecisionOutcome, DecisionRecord, ExitCode, SignatureRequest};
use std::time::SystemTime;

/// The signature is proof of the grant, never a wire payload — the target
/// does not see it; the enforcement point is the signer itself.
pub(crate) async fn execute_granted(
    state: &AppState,
    agent: &str,
    req: &CommandRequest,
    classification: &Classification,
    grant_ttl: Option<std::time::Duration>,
) -> Response {
    let host_key = match pinned_host_key(&state.config.hosts, &req.host) {
        Some(key) => key.to_string(),
        None => {
            if let Err(journal_err) = append_record(
                state,
                agent,
                req,
                classification,
                CommandStatus::Denied,
                None,
            )
            .await
            {
                tracing::warn!(stage = "journal", error = %journal_err, "audit row for missing host pin failed");
            }
            return execution_error(
                "signer",
                CoreError::Config("no pinned host key for target".into()),
            );
        }
    };
    let signature = match state
        .signer
        .sign(&SignatureRequest {
            agent: agent.to_string(),
            family: classification.family.clone(),
            target_host: req.host.clone(),
            host_key,
            command_raw: req.command.clone(),
        })
        .await
    {
        Ok(signature) => signature,
        Err(_) => {
            // The signer is the enforcement point: a refusal is a hard
            // refusal. The attempt is audited like any other denial — a
            // journal failure here must not hide the refusal.
            if let Err(journal_err) = append_record(
                state,
                agent,
                req,
                classification,
                CommandStatus::Denied,
                None,
            )
            .await
            {
                tracing::error!(stage = "journal", error = %journal_err, "audit row for signer denial failed");
            }
            let raison = "execution failed".to_string();
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(CommandResponse {
                    statut: "error",
                    sortie: None,
                    raison: Some(raison),
                    code_retour: ExitCode::SshError.code(),
                    id: None,
                }),
            )
                .into_response();
        }
    };
    let _ = signature;
    execute_and_journal(
        state,
        agent,
        req,
        classification,
        Some(DecisionRecord {
            ts: SystemTime::now(),
            agent: agent.to_string(),
            target_host: req.host.clone(),
            family: classification.family.clone(),
            level: classification.level,
            outcome: DecisionOutcome::AutoGrant,
            decided_by: "auto_grant".to_string(),
            reason: None,
            grant_ttl,
        }),
    )
    .await
}
