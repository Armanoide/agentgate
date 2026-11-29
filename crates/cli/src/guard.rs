//! The stale/invalidation guard shared by approve and deny — the journaling
//! lives in `engine::guard::journal_stale`; this wraps it with the CLI's
//! delete-and-refuse policy.

use engine::guard::{journal_stale, StaleAction};
use engine::model::ApprovalRequest;
use engine::ports::{ApprovalStore, LogStore};

use crate::error::ApproveError;

/// The stale/invalidation guard shared by approve and deny — the request was
/// re-read fresh, and a lapsed window or a rotated host key makes it honestly
/// refused: journaled as the outcome, closed, then reported.
pub(crate) async fn guard_request(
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
    Err(ApproveError::Refused(match action {
        StaleAction::Expired => "request expired — resubmit the command",
        StaleAction::Invalidated => "host key changed since the request — re-approve",
    }))
}
