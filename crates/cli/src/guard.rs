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
    // The id dies with the request — a dead scope must not leave a live id
    // that could re-de-couple and approve the next request on the same scope.
    if let Some(id) = &request.id {
        approvals
            .mapping_delete(id)
            .await
            .map_err(ApproveError::Store)?;
    }
    Err(ApproveError::Refused(match action {
        StaleAction::Expired => "request expired — resubmit the command",
        StaleAction::Invalidated => "host key changed since the request — re-approve",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use engine::model::Level;
    use fakes::{FakeApprovalStore, FakeLogStore};

    /// A stale request that carries an id: closing it must kill the mapping too,
    /// or the dead id stays resolvable and re-de-couples to approve a later request.
    #[tokio::test]
    async fn guard_stale_deletes_request_and_its_mapping() {
        let approvals = FakeApprovalStore::default();
        let logs = FakeLogStore::default();
        let request = ApprovalRequest {
            id: Some("a7f2-9c3d".into()),
            agent: "harnessA".into(),
            target_host: "machineA".into(),
            family: "docker restart".into(),
            level: Level::L3,
            command_raw: "docker restart nginx".into(),
            host_key: "".into(),
        };
        approvals
            .mapping_create("a7f2-9c3d", "harnessA", "docker restart", "machineA")
            .await
            .expect("mapping");

        let err = guard_request(&approvals, &logs, &request, true, "")
            .await
            .expect_err("expired — refuse");

        assert!(matches!(err, ApproveError::Refused(_)));
        assert_eq!(
            approvals.mapping_get("a7f2-9c3d").await.unwrap(),
            None,
            "the dead id is un-resolvable"
        );
        assert!(
            approvals
                .get("harnessA", "docker restart", "machineA")
                .await
                .unwrap()
                .is_none(),
            "the request is deleted"
        );
    }
}
