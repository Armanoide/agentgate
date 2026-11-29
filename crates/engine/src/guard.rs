//! Stale/host-key-changed guard — shared by the gateway (submit time) and the
//! CLI (read time). Pure logic over the ports: journal the honest outcome and
//! tell the caller what happened. The caller keeps its own delete policy.

use crate::error::CoreError;
use crate::model::{ApprovalRequest, DecisionOutcome, DecisionRecord};
use crate::ports::LogStore;
use std::time::SystemTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaleAction {
    Expired,
    Invalidated,
}

pub async fn journal_stale(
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
