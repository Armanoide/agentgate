//! The `/api/command` submit flow: classify → grant check → policy eval →
//! dispatch (execute / approval-required / refused). Transport-free — the
//! gateway handler maps the outcome to an HTTP envelope. Fail-closed throughout:
//! a store failure is never silently a "no grant" or an execution.

use crate::decisions::journal_stale;
use crate::ports::{
    ApprovalStore, CredsProvider, GrantStore, LogStore, SignerClient, TargetExecutor,
};
use domain::classification::{classify, Classification};
use domain::config::GatewayConfig;
use domain::error::CoreError;
use domain::model::{
    ApprovalRequest, Command, CommandRecord, CommandStatus, DecisionOutcome, DecisionRecord, Level,
    SignatureRequest,
};
use domain::policy::{Decision, PolicyCheck, Refusal};
use domain::redact::redact_secrets;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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

/// Journal one command row — the audit trail is the point of the gateway.
async fn append_record(
    logs: &dyn LogStore,
    req: &SubmitRequest<'_>,
    classification: &Classification,
    status: CommandStatus,
    exit_code: Option<i32>,
) -> Result<(), CoreError> {
    logs.append_command(&CommandRecord {
        ts: SystemTime::now(),
        agent: req.agent.to_string(),
        target_host: req.host.to_string(),
        level: classification.level,
        family: classification.family.clone(),
        // classification still reads the raw command; the journal keeps only the masked text
        command_raw: redact_secrets(req.command),
        status,
        exit_code,
        decision_id: None,
    })
    .await
}

/// Honest backend-failure reporting — the handler logs the stage and answers
/// 500 "execution failed" code 9. The audit attempt is the caller's, before
/// this returns.
fn fail(stage: &'static str, error: CoreError) -> CommandOutcome {
    CommandOutcome::ExecutionFailed { stage, error }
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

/// Execute on the target and journal the outcome. A journal failure is surfaced,
/// never silently dropped. `decision` is the journaled decision row (granted path only).
async fn execute_and_journal(
    deps: &CommandDeps<'_>,
    req: &SubmitRequest<'_>,
    classification: &Classification,
    decision: Option<DecisionRecord>,
) -> CommandOutcome {
    let (creds, _ttl) = match deps.creds.get_ssh_creds(req.host, req.user).await {
        Ok(ok) => ok,
        Err(e) => {
            // failed before execution — the attempt is audited
            if let Err(journal_err) =
                append_record(deps.logs, req, classification, CommandStatus::Denied, None).await
            {
                tracing::warn!(stage = "journal", error = %journal_err, "audit row for creds failure failed");
            }
            return fail("creds provider", e);
        }
    };
    let command = Command {
        agent: req.agent.to_string(),
        target_host: req.host.to_string(),
        user: req.user.to_string(),
        raw: req.command.to_string(),
    };
    let output = match deps.targets.execute(&command, &creds).await {
        Ok(output) => output,
        Err(e) => {
            if let Err(journal_err) =
                append_record(deps.logs, req, classification, CommandStatus::Denied, None).await
            {
                tracing::warn!(stage = "journal", error = %journal_err, "audit row for executor failure failed");
            }
            return fail("target executor", e);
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
        deps.logs,
        req,
        classification,
        CommandStatus::Executed,
        Some(exit_code),
    )
    .await
    {
        Ok(()) => {
            if let Some(record) = decision {
                if let Err(e) = deps.logs.append_decision(&record).await {
                    return fail("journal", e);
                }
            }
            CommandOutcome::Executed { sortie, exit_code }
        }
        // shortcut: command ran but the agent sees "error" if journaling fails —
        // harmless for read-only LSafe, real once the LogStore is real
        Err(e) => fail("journal", e),
    }
}

/// The granted LReview/LDanger path: bind the signer to the pinned host key, then execute
/// and journal with an auto-grant decision row. The signature is proof of the
/// grant, never a wire payload — the enforcement point is the signer itself.
async fn execute_granted(
    deps: &CommandDeps<'_>,
    req: &SubmitRequest<'_>,
    classification: &Classification,
    grant_ttl: Option<Duration>,
) -> CommandOutcome {
    let host_key = match crate::pinned_host_key(&deps.config.hosts, req.host) {
        Some(key) => key.to_string(),
        None => {
            if let Err(journal_err) =
                append_record(deps.logs, req, classification, CommandStatus::Denied, None).await
            {
                tracing::warn!(stage = "journal", error = %journal_err, "audit row for missing host pin failed");
            }
            return fail(
                "signer",
                CoreError::Config("no pinned host key for target".into()),
            );
        }
    };
    let signature = match deps
        .signer
        .sign(&SignatureRequest {
            agent: req.agent.to_string(),
            family: classification.family.clone(),
            target_host: req.host.to_string(),
            host_key,
            command_raw: req.command.to_string(),
        })
        .await
    {
        Ok(signature) => signature,
        Err(e) => {
            // The signer is the enforcement point: a refusal is a hard refusal.
            // The attempt is audited like any other denial — a journal failure
            // here must not hide the refusal.
            if let Err(journal_err) =
                append_record(deps.logs, req, classification, CommandStatus::Denied, None).await
            {
                tracing::error!(stage = "journal", error = %journal_err, "audit row for signer denial failed");
            }
            return fail("signer", e);
        }
    };
    let _ = signature;
    execute_and_journal(
        deps,
        req,
        classification,
        Some(DecisionRecord {
            ts: SystemTime::now(),
            agent: req.agent.to_string(),
            target_host: req.host.to_string(),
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

/// Open (or reuse) the pending approval for this submission. `exit_code` is the
/// policy's pending exit code. Closes any stale ask first, journals the attempt,
/// then mints a collision-free id.
async fn open_pending(
    deps: &CommandDeps<'_>,
    req: &SubmitRequest<'_>,
    classification: &Classification,
    exit_code: i32,
) -> CommandOutcome {
    let pinned = crate::pinned_host_key(&deps.config.hosts, req.host).unwrap_or("");
    // Stale / host-key-changed guard: the old request is journaled as
    // its honest outcome and closed before the fresh pending flow. This
    // branch owns the delete policy and the honest error if it cannot close.
    let mut stale_delete_failed = false;
    match deps
        .requests
        .get(req.agent, &classification.family, req.host)
        .await
    {
        Ok(Some((old, expired))) => {
            match journal_stale(deps.logs, &old, expired, pinned).await {
                Ok(Some(_action)) => {
                    if let Err(e) = deps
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
                        if let Err(e) = deps.requests.mapping_delete(id).await {
                            tracing::warn!(stage = "request mapping", error = %e, "stale request mapping delete failed");
                        }
                    }
                }
                Ok(None) => {}
                Err(e) => return fail("journal", e),
            }
        }
        Ok(None) => {}
        Err(e) => return fail("approval request", e),
    }
    if stale_delete_failed {
        return CommandOutcome::StaleCloseFailed;
    }
    // Journal first: every submission lands in the audit trail even
    // if the request store is down — the attempt is the auditable event.
    // A journaled pending row can outlive a request that never landed;
    // an auditor reads it as an attempt, not an open request.
    if let Err(e) =
        append_record(deps.logs, req, classification, CommandStatus::Pending, None).await
    {
        return fail("journal", e);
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
            agent: req.agent.to_string(),
            target_host: req.host.to_string(),
            family: classification.family.clone(),
            level: classification.level,
            // the console queue and history read this field — never expose secrets
            command_raw: redact_secrets(req.command),
            host_key: pinned.to_string(),
            created_at: Some(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
            ),
        };
        match deps
            .requests
            .create(&request, Duration::from_secs(deps.config.request_ttl_secs))
            .await
        {
            Ok(true) => {
                match deps
                    .requests
                    .mapping_create(&id, req.agent, &classification.family, req.host)
                    .await
                {
                    Ok(true) => {
                        pending_id = Some(id);
                        break;
                    }
                    Ok(false) => {
                        tracing::warn!("request id collision — regenerating");
                        if let Err(e) = deps
                            .requests
                            .delete(req.agent, &classification.family, req.host)
                            .await
                        {
                            return fail("approval request", e);
                        }
                    }
                    Err(e) => return fail("approval request", e),
                }
            }
            Ok(false) => {
                // dedup: the open request's id is the answer — no second
                // request, no new mapping, no overwrite. A store failure
                // is an error, never a pending answer stripped of its id.
                match deps
                    .requests
                    .get(req.agent, &classification.family, req.host)
                    .await
                {
                    Ok(Some((open, _))) => pending_id = open.id,
                    Ok(None) => {}
                    Err(e) => return fail("approval request", e),
                }
                break;
            }
            Err(e) => return fail("approval request", e),
        }
    }
    let Some(pending_id) = pending_id else {
        // every id collided and each fresh request was closed again —
        // nothing is open, so answering "pending" would be a lie
        return fail(
            "approval request",
            CoreError::RequestStore(format!(
                "no unique request id after {ID_COLLISION_RETRIES} attempts"
            )),
        );
    };
    CommandOutcome::ApprovalRequired {
        id: pending_id,
        exit_code,
    }
}
