//! The approve/deny flows, moved out of the engine so every front (gateway
//! `/api/decision`, and nothing else) places grants through one guarded path:
//! re-validate the open request, place the grant or journal the denial,
//! close the ask — fail-closed.

use crate::ports::{ApprovalStore, GrantStore, LogStore};
use domain::error::CoreError;
use domain::grant::DEFAULT_GRANT_TTL;
use domain::model::{ApprovalRequest, DecisionOutcome, DecisionRecord, Grant};
use std::time::SystemTime;

/// Stale / host-key-changed verdict — shared by the submit guard and approve/deny.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaleAction {
    Expired,
    Invalidated,
}

/// Journal the honest outcome of a stale or invalidated request and tell the
/// caller which it was. Pure logic over the ports — the caller keeps its own
/// delete policy.
pub(crate) async fn journal_stale(
    logs: &dyn LogStore,
    request: &ApprovalRequest,
    expired: bool,
    current_pin: &str,
) -> Result<Option<StaleAction>, CoreError> {
    let action = if expired {
        StaleAction::Expired
    } else if request.host_key != current_pin {
        StaleAction::Invalidated
    } else {
        return Ok(None);
    };
    let (outcome, decided_by, reason) = match action {
        StaleAction::Expired => (DecisionOutcome::Expired, "timeout", None),
        StaleAction::Invalidated => (
            DecisionOutcome::Denied,
            "invalidation",
            Some("host key changed".to_string()),
        ),
    };
    logs.append_decision(&DecisionRecord {
        ts: SystemTime::now(),
        agent: request.agent.clone(),
        target_host: request.target_host.clone(),
        family: request.family.clone(),
        level: request.level,
        outcome,
        decided_by: decided_by.to_string(),
        reason,
        grant_ttl: None,
    })
    .await?;
    Ok(Some(action))
}

/// Identity of the scope to approve — keyed by the store. The request's own
/// id comes from the re-read request, never from the caller's arguments.
pub struct ApproveArgs {
    pub agent: String,
    pub family: String,
    pub host: String,
}

/// One scope to deny: the request identity plus the motif for the journal.
pub struct DenyArgs {
    pub agent: String,
    pub family: String,
    pub host: String,
    pub reason: String,
}

/// The approve/deny error surface — the front maps it to exit codes or statuts.
#[derive(Debug)]
pub enum ApproveError {
    /// No open request — refuse, never place a grant for a scope never asked.
    Refused(&'static str),
    /// The open request is stale — expired or invalidated by a host-key change.
    /// Carries the guard's verdict so the front classifies without string-matching.
    Expired(StaleAction),
    /// Backend failure — the front reports honestly. A grant may already be
    /// placed when the decision journal failed; the caller must not hide it.
    Store(CoreError),
}

impl ApproveError {
    pub fn exit_code(&self) -> u8 {
        match self {
            ApproveError::Refused(_) | ApproveError::Expired(_) => 6,
            ApproveError::Store(_) => 9,
        }
    }

    pub fn message(&self) -> String {
        match self {
            ApproveError::Refused(reason) => reason.to_string(),
            ApproveError::Expired(action) => match action {
                StaleAction::Expired => "request expired — resubmit the command".to_string(),
                StaleAction::Invalidated => {
                    "host key changed since the request — re-approve".to_string()
                }
            },
            ApproveError::Store(e) => format!("backend error: {e}"),
        }
    }
}

/// The stale/invalidation guard shared by approve and deny — the journaling
/// lives in [`journal_stale`]; this wraps it with the delete-and-refuse policy.
async fn guard_request(
    approvals: &dyn ApprovalStore,
    logs: &dyn LogStore,
    request: &ApprovalRequest,
    expired: bool,
    current_pin: &str,
) -> Result<(), ApproveError> {
    let Some(action) = journal_stale(logs, request, expired, current_pin)
        .await
        .map_err(ApproveError::Store)?
    else {
        return Ok(());
    };
    approvals
        .delete(&request.agent, &request.family, &request.target_host)
        .await
        .map_err(ApproveError::Store)?;
    // the request is already closed; a lingering mapping is harmless — the
    // /api/decision id-match guard refuses stale ids, so never mask Expired
    if let Some(id) = &request.id {
        let _ = approvals.mapping_delete(id).await;
    }
    Err(ApproveError::Expired(action))
}

/// The full approve flow. The request is re-validated just before the grant
/// goes in — the TTL race window is tiny, the hook stays fail-closed.
pub async fn run_approve(
    approvals: &dyn ApprovalStore,
    grants: &dyn GrantStore,
    logs: &dyn LogStore,
    args: &ApproveArgs,
    current_pin: &str,
    decided_by: &str,
) -> Result<(), ApproveError> {
    let Some((request, expired)) = approvals
        .get(&args.agent, &args.family, &args.host)
        .await
        .map_err(ApproveError::Store)?
    else {
        return Err(ApproveError::Refused(
            "no open request for (agent, family, host)",
        ));
    };
    guard_request(approvals, logs, &request, expired, current_pin).await?;

    grants
        .put(
            &Grant {
                agent: args.agent.clone(),
                family: args.family.clone(),
                target_host: args.host.clone(),
            },
            DEFAULT_GRANT_TTL,
        )
        .await
        .map_err(ApproveError::Store)?;

    logs.append_decision(&DecisionRecord {
        ts: SystemTime::now(),
        agent: args.agent.clone(),
        target_host: args.host.clone(),
        family: args.family.clone(),
        level: request.level,
        outcome: DecisionOutcome::Approved,
        decided_by: decided_by.to_string(),
        reason: None,
        grant_ttl: Some(DEFAULT_GRANT_TTL),
    })
    .await
    .map_err(ApproveError::Store)?;

    // Approved — close the ask so a re-run cannot approve twice. A failure
    // here leaves the request open: the caller reports it honestly.
    approvals
        .delete(&args.agent, &args.family, &args.host)
        .await
        .map_err(ApproveError::Store)?;
    // The id dies with the request — whatever form the operator typed, a dead
    // scope must not leave a live id that could approve the next request.
    if let Some(id) = &request.id {
        approvals
            .mapping_delete(id)
            .await
            .map_err(ApproveError::Store)?;
    }
    Ok(())
}

/// The full deny flow: re-validate the open request, then journal the
/// denial and close the ask. Fail-closed: a no-request or a stale/invalidated
/// request is refused honestly, nothing is journaled beyond the outcome.
pub async fn run_deny(
    approvals: &dyn ApprovalStore,
    logs: &dyn LogStore,
    args: &DenyArgs,
    current_pin: &str,
    decided_by: &str,
) -> Result<(), ApproveError> {
    let Some((request, expired)) = approvals
        .get(&args.agent, &args.family, &args.host)
        .await
        .map_err(ApproveError::Store)?
    else {
        return Err(ApproveError::Refused("no open request for scope"));
    };
    guard_request(approvals, logs, &request, expired, current_pin).await?;

    logs.append_decision(&DecisionRecord {
        ts: SystemTime::now(),
        agent: args.agent.clone(),
        target_host: args.host.clone(),
        family: args.family.clone(),
        level: request.level,
        outcome: DecisionOutcome::Denied,
        decided_by: decided_by.to_string(),
        reason: Some(args.reason.clone()),
        grant_ttl: None,
    })
    .await
    .map_err(ApproveError::Store)?;

    approvals
        .delete(&args.agent, &args.family, &args.host)
        .await
        .map_err(ApproveError::Store)?;
    // The id dies with the request — whatever form the operator typed, a dead
    // scope must not leave a live id that could resolve the next request.
    if let Some(id) = &request.id {
        approvals
            .mapping_delete(id)
            .await
            .map_err(ApproveError::Store)?;
    }
    Ok(())
}
