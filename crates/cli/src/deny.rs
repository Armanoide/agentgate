//! The deny flow: re-validate the open request, journal the denial, close the ask.

use engine::model::{DecisionOutcome, DecisionRecord};
use engine::ports::{ApprovalStore, LogStore};
use std::time::SystemTime;

use crate::args::DenyArgs;
use crate::error::ApproveError;
use crate::guard::guard_request;

/// The full deny flow: re-validate the open request, then journal the
/// denial and close the ask. Fail-closed: a no-request or a stale/invalidated
/// request is refused honestly, nothing is journaled beyond the outcome.
pub async fn run_deny(
    approvals: &dyn ApprovalStore,
    logs: &dyn LogStore,
    args: &DenyArgs,
    current_pin: &str,
    decided_by: &str,
) -> Result<String, ApproveError> {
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
    Ok(format!("denied: {}", args.reason))
}

#[cfg(test)]
mod tests {
    use super::*;
    use engine::model::Level;
    use fakes::{FakeApprovalStore, FakeLogStore};
    use std::sync::Arc;
    use std::time::Duration;

    fn fixture_request() -> engine::model::ApprovalRequest {
        engine::model::ApprovalRequest {
            id: None,
            agent: "harnessA".into(),
            target_host: "machineA".into(),
            family: "docker restart".into(),
            level: Level::L3,
            command_raw: "docker restart nginx".into(),
            host_key: "".into(),
        }
    }

    fn deny_args() -> DenyArgs {
        DenyArgs {
            agent: "harnessA".into(),
            family: "docker restart".into(),
            host: "machineA".into(),
            reason: "out of policy".into(),
        }
    }

    #[tokio::test]
    async fn deny_journals_denial_with_motif_and_closes_request() {
        let approvals = FakeApprovalStore::default();
        let logs = FakeLogStore::default();
        approvals
            .create(&fixture_request(), Duration::from_secs(300))
            .await
            .expect("create");

        let message = run_deny(&approvals, &logs, &deny_args(), "", "operatorA")
            .await
            .expect("deny");

        assert_eq!(message, "denied: out of policy");
        let decisions = logs.decisions();
        assert_eq!(decisions.len(), 1, "one decision row");
        assert_eq!(decisions[0].outcome, DecisionOutcome::Denied);
        assert_eq!(decisions[0].decided_by, "operatorA");
        assert_eq!(decisions[0].reason, Some("out of policy".to_string()));
        assert_eq!(decisions[0].level, Level::L3);
        assert_eq!(decisions[0].family, "docker restart");
        assert_eq!(decisions[0].target_host, "machineA");
        assert_eq!(decisions[0].agent, "harnessA");
        assert_eq!(decisions[0].grant_ttl, None);
        assert!(
            approvals
                .get("harnessA", "docker restart", "machineA")
                .await
                .unwrap()
                .is_none(),
            "the request is deleted"
        );
    }

    #[tokio::test]
    async fn deny_refuses_without_open_request_and_journals_nothing() {
        let approvals = FakeApprovalStore::default();
        let logs = FakeLogStore::default();

        let err = run_deny(&approvals, &logs, &deny_args(), "", "operatorA")
            .await
            .expect_err("no request — refuse");

        assert!(matches!(err, ApproveError::Refused(_)));
        assert_eq!(err.exit_code(), 6);
        assert_eq!(err.message(), "no open request for scope");
        assert!(logs.decisions().is_empty(), "no decision without a request");
    }

    #[tokio::test]
    async fn deny_stale_request_journals_expired_and_refuses() {
        let clock = Arc::new(fakes::FakeClock::default());
        let approvals = FakeApprovalStore::with_clock(clock.clone());
        let logs = FakeLogStore::default();
        approvals
            .create(&fixture_request(), Duration::from_secs(300))
            .await
            .expect("create");
        clock.advance(Duration::from_secs(301));

        let err = run_deny(&approvals, &logs, &deny_args(), "", "operatorA")
            .await
            .expect_err("stale — refuse");

        assert!(matches!(err, ApproveError::Refused(_)));
        assert_eq!(err.exit_code(), 6);
        assert_eq!(err.message(), "request expired — resubmit the command");
        let decisions = logs.decisions();
        assert_eq!(decisions.len(), 1, "one decision row");
        assert_eq!(decisions[0].outcome, DecisionOutcome::Expired);
        assert_eq!(decisions[0].decided_by, "timeout");
        assert_eq!(decisions[0].reason, None);
        assert!(
            approvals
                .get("harnessA", "docker restart", "machineA")
                .await
                .unwrap()
                .is_none(),
            "the stale request is deleted"
        );
    }

    #[tokio::test]
    async fn deny_with_changed_host_key_journals_invalidation_and_refuses() {
        let approvals = FakeApprovalStore::default();
        let logs = FakeLogStore::default();
        let mut request = fixture_request();
        request.host_key = "ssh-ed25519 AAAA_OLD machineA".into();
        approvals
            .create(&request, Duration::from_secs(300))
            .await
            .expect("create");

        let err = run_deny(
            &approvals,
            &logs,
            &deny_args(),
            "ssh-ed25519 AAAA_NEW machineA",
            "operatorA",
        )
        .await
        .expect_err("pin mismatch — refuse");

        assert!(matches!(err, ApproveError::Refused(_)));
        assert_eq!(err.exit_code(), 6);
        assert_eq!(
            err.message(),
            "host key changed since the request — re-approve"
        );
        let decisions = logs.decisions();
        assert_eq!(decisions.len(), 1, "one decision row");
        assert_eq!(decisions[0].outcome, DecisionOutcome::Denied);
        assert_eq!(decisions[0].decided_by, "invalidation");
        assert_eq!(decisions[0].reason, Some("host key changed".to_string()));
        assert!(
            approvals
                .get("harnessA", "docker restart", "machineA")
                .await
                .unwrap()
                .is_none(),
            "the invalidated request is deleted"
        );
    }

    /// The by-id deny path exactly as the CLI wiring runs it: resolve, deny,
    /// close request AND mapping.
    #[tokio::test]
    async fn deny_by_id_resolves_scope_and_deletes_request_and_mapping() {
        let approvals = FakeApprovalStore::default();
        let logs = FakeLogStore::default();
        let mut request = fixture_request();
        request.id = Some("b1c2-d3e4".into());
        approvals
            .create(&request, Duration::from_secs(300))
            .await
            .expect("create");
        approvals
            .mapping_create("b1c2-d3e4", "harnessA", "docker restart", "machineA")
            .await
            .expect("mapping");

        let (_id, agent, family, host) =
            crate::resolve_scope(&approvals, "deny", &["b1c2-d3e4".into()])
                .await
                .expect("id resolves to its scope");
        let args = DenyArgs {
            agent: agent.clone(),
            family: family.clone(),
            host: host.clone(),
            reason: "test deny path".into(),
        };
        let message = run_deny(&approvals, &logs, &args, "", "operatorA")
            .await
            .expect("deny by id");
        assert_eq!(message, "denied: test deny path");

        let decisions = logs.decisions();
        assert_eq!(decisions.len(), 1, "one decision row");
        assert_eq!(decisions[0].outcome, DecisionOutcome::Denied);
        assert_eq!(decisions[0].reason, Some("test deny path".to_string()));
        assert!(
            approvals
                .get(&agent, &family, &host)
                .await
                .unwrap()
                .is_none(),
            "the request is deleted"
        );
        assert_eq!(
            approvals.mapping_get("b1c2-d3e4").await.unwrap(),
            None,
            "the id is dead after the denial"
        );
    }

    /// The legacy scope form on a request that DOES carry an id: the mapping
    /// must die too, or the dead id resolves the next request on the scope.
    #[tokio::test]
    async fn deny_by_legacy_scope_still_kills_the_requests_mapping() {
        let approvals = FakeApprovalStore::default();
        let logs = FakeLogStore::default();
        let mut request = fixture_request();
        request.id = Some("b1c2-d3e4".into());
        approvals
            .create(&request, Duration::from_secs(300))
            .await
            .expect("create");
        approvals
            .mapping_create("b1c2-d3e4", "harnessA", "docker restart", "machineA")
            .await
            .expect("mapping");

        run_deny(&approvals, &logs, &deny_args(), "", "operatorA")
            .await
            .expect("deny by scope");

        assert_eq!(
            approvals.mapping_get("b1c2-d3e4").await.unwrap(),
            None,
            "the id is dead even though the operator never typed it"
        );
    }

    #[tokio::test]
    async fn deny_by_unknown_id_refuses_and_journals_nothing() {
        let approvals = FakeApprovalStore::default();
        let logs = FakeLogStore::default();

        let err = crate::resolve_scope(&approvals, "deny", &["dead-beef".into()])
            .await
            .expect_err("unknown id — refuse");
        assert!(matches!(err, ApproveError::Refused(_)));
        assert_eq!(err.exit_code(), 6);
        assert!(logs.decisions().is_empty(), "nothing journaled");
    }

    #[tokio::test]
    async fn deny_wrong_arity_is_a_usage_error() {
        let approvals = FakeApprovalStore::default();
        let err = crate::resolve_scope(&approvals, "deny", &[])
            .await
            .expect_err("no positionals — usage");
        assert!(matches!(err, ApproveError::Usage(_)));
        assert_eq!(err.exit_code(), 2);
        assert!(err
            .message()
            .contains("agentgate deny <request-id> | <agent> <family> <host>"));
    }
}
