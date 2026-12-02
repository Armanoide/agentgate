//! Execute on the target and journal the outcome — the audit trail is the
//! point of the gateway.

use crate::api::shared::{append_record, execution_error, json_response, AppState, CommandRequest};
use axum::response::Response;
use engine::classification::Classification;
use engine::model::{Command, CommandStatus, DecisionRecord};
use engine::redact::redact_secrets;

/// Execute the L1 path and journal it. A journal failure is surfaced, never
/// silently dropped — the audit trail is the point of the gateway.
/// `decision` is the journaled decision row (L2/L3 auto-grant only).
pub(crate) async fn execute_and_journal(
    state: &AppState,
    agent: &str,
    req: &CommandRequest,
    classification: &Classification,
    decision: Option<DecisionRecord>,
) -> Response {
    let (creds, _ttl) = match state.creds.get_ssh_creds(&req.host, &req.user).await {
        Ok(ok) => ok,
        Err(e) => {
            // failed before execution — the attempt is audited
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
                tracing::warn!(stage = "journal", error = %journal_err, "audit row for creds failure failed");
            }
            return execution_error("creds provider", e);
        }
    };
    let command = Command {
        agent: agent.to_string(),
        target_host: req.host.clone(),
        user: req.user.clone(),
        raw: req.command.clone(),
    };
    let output = match state.targets.execute(&command, &creds).await {
        Ok(output) => output,
        Err(e) => {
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
                tracing::warn!(stage = "journal", error = %journal_err, "audit row for executor failure failed");
            }
            return execution_error("target executor", e);
        }
    };
    // shortcut: no sortie size cap, truncate when the real SSH executor lands
    let sortie = [output.stdout.as_str(), output.stderr.as_str()]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    let sortie = redact_secrets(&sortie);
    let exit_code = output.exit_code;

    match append_record(
        state,
        agent,
        req,
        classification,
        CommandStatus::Executed,
        Some(exit_code),
    )
    .await
    {
        Ok(()) => {
            if let Some(record) = decision {
                if let Err(e) = state.logs.append_decision(&record).await {
                    return execution_error("journal", e);
                }
            }
            json_response("executed", Some(sortie), None, exit_code)
        }
        // shortcut: command ran but the agent sees "error" if journaling fails —
        // harmless for read-only L1, real once the LogStore is real
        Err(e) => execution_error("journal", e),
    }
}
