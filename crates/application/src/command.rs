//! The `/api/command` submit flow: classify → grant check → policy eval →
//! dispatch (execute / approval-required / refused). Transport-free — the
//! gateway handler maps the outcome to an HTTP envelope. Fail-closed throughout:
//! a store failure is never silently a "no grant" or an execution.

use crate::ports::{
    ApprovalStore, CredsProvider, GrantStore, LogStore, SignerClient, TargetExecutor,
};
use domain::classification::classify;
use domain::config::GatewayConfig;
use domain::error::CoreError;
use domain::model::{CommandStatus, Level};
use domain::policy::{Decision, PolicyCheck, Refusal};

mod flow;

use flow::{append_record, execute_and_journal, execute_granted, fail, open_pending};

/// The ports the submit flow runs on — borrowed from the composition root.
pub struct CommandDeps<'a> {
    pub creds: &'a dyn CredsProvider,
    pub targets: &'a dyn TargetExecutor,
    pub logs: &'a dyn LogStore,
    pub grants: &'a dyn GrantStore,
    pub requests: &'a dyn ApprovalStore,
    pub signer: &'a dyn SignerClient,
    pub config: &'a GatewayConfig,
}

/// The authenticated submission — borrowed from the transport layer.
pub struct SubmitRequest<'a> {
    pub agent: &'a str,
    pub command: &'a str,
    pub host: &'a str,
    pub user: &'a str,
}

/// The submit outcome the HTTP handler maps to an envelope. Every variant is a
/// final answer; the service never returns partial state.
pub enum CommandOutcome {
    /// Executed on the target — `sortie` is redacted, `exit_code` is the target's.
    Executed { sortie: String, exit_code: i32 },
    /// Policy refusal — `exit_code` is the policy's semantic code (6).
    Refused {
        raison: &'static str,
        exit_code: i32,
    },
    /// Approval opened — `id` is what the operator approves/denies.
    ApprovalRequired { id: String, exit_code: i32 },
    /// Backend failure — the handler answers HTTP 500, statut "error", code 9,
    /// logging the stage and error honestly.
    ExecutionFailed {
        stage: &'static str,
        error: CoreError,
    },
    /// A stale request could not be closed — HTTP 200, statut "error", code 9.
    StaleCloseFailed,
}

/// The full submit flow for one authenticated request.
pub async fn execute(deps: &CommandDeps<'_>, req: SubmitRequest<'_>) -> CommandOutcome {
    let classification = classify(req.command);
    // LSafe never needs a grant. LReview/LDanger read the store: a Redis failure is
    // fail-closed — the command must not degrade to "no grant" silently.
    let grant_ttl = if classification.level == Level::LSafe {
        None
    } else {
        match deps
            .grants
            .check(req.agent, &classification.family, req.host)
            .await
        {
            Ok(Some(ttl)) => Some(ttl),
            Ok(None) => None,
            Err(e) => {
                if let Err(journal_err) = append_record(
                    deps.logs,
                    &req,
                    &classification,
                    CommandStatus::Denied,
                    None,
                )
                .await
                {
                    tracing::warn!(stage = "journal", error = %journal_err, "audit row for grant-check failure failed");
                }
                return fail("grant check", e);
            }
        }
    };
    let has_grant = grant_ttl.is_some();
    let decision = deps.config.evaluate(&PolicyCheck {
        agent: req.agent,
        target_host: req.host,
        family: &classification.family,
        command: req.command,
        level: classification.level,
        has_grant,
    });

    match &decision {
        Decision::Execute => {
            if classification.level == Level::LSafe {
                execute_and_journal(deps, &req, &classification, None).await
            } else {
                execute_granted(deps, &req, &classification, grant_ttl).await
            }
        }
        Decision::ApprovalRequired => {
            open_pending(deps, &req, &classification, decision.exit_code().code()).await
        }
        Decision::Refused(reason) => {
            let raison = match reason {
                Refusal::NotAuthorized => "agent not authorized on (host, family)",
                Refusal::Forbidden => "forbidden pattern or blacklisted family",
            };
            match append_record(
                deps.logs,
                &req,
                &classification,
                CommandStatus::Denied,
                None,
            )
            .await
            {
                Ok(()) => CommandOutcome::Refused {
                    raison,
                    exit_code: decision.exit_code().code(),
                },
                Err(e) => fail("journal", e),
            }
        }
    }
}
