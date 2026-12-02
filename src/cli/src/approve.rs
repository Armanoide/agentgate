//! The approve flow: re-validate the open request, place the grant, journal
//! the approval — fail-closed.

use engine::grant::DEFAULT_GRANT_TTL;
use engine::model::{DecisionOutcome, DecisionRecord, Grant};
use engine::ports::{ApprovalStore, GrantStore, LogStore};
use std::time::SystemTime;

use crate::args::ApproveArgs;
use crate::error::ApproveError;
use crate::guard::guard_request;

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

#[cfg(test)]
mod tests {
    use super::*;
    use engine::model::Level;
    use fakes::{FakeApprovalStore, FakeGrantStore, FakeLogStore};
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

    fn args() -> ApproveArgs {
        ApproveArgs {
            agent: "harnessA".into(),
            family: "docker restart".into(),
            host: "machineA".into(),
        }
    }

    #[tokio::test]
    async fn approve_refuses_without_open_request_and_places_nothing() {
        let approvals = FakeApprovalStore::default();
        let grants = FakeGrantStore::default();
        let logs = FakeLogStore::default();

        let err = run_approve(&approvals, &grants, &logs, &args(), "", "operatorA")
            .await
            .expect_err("no request — refuse");

        assert!(matches!(err, ApproveError::Refused(_)));
        assert_eq!(err.exit_code(), 6);
        assert_eq!(err.message(), "no open request for (agent, family, host)");
        assert_eq!(
            grants
                .check("harnessA", "docker restart", "machineA")
                .await
                .unwrap(),
            None,
            "no grant without a request"
        );
        assert!(logs.decisions().is_empty(), "no decision without a request");
    }

    #[tokio::test]
    async fn approve_places_grant_and_journals_approved_decision() {
        let approvals = FakeApprovalStore::default();
        let grants = FakeGrantStore::default();
        let logs = FakeLogStore::default();
        let request = fixture_request();
        approvals
            .create(&request, Duration::from_secs(300))
            .await
            .expect("create");

        run_approve(&approvals, &grants, &logs, &args(), "", "operatorA")
            .await
            .expect("approve");

        let ttl = grants
            .check("harnessA", "docker restart", "machineA")
            .await
            .unwrap()
            .expect("grant placed");
        assert!(
            ttl > Duration::from_secs(2 * 60 * 60 - 10) && ttl <= DEFAULT_GRANT_TTL,
            "grant placed with the 2 h TTL (remaining {ttl:?})"
        );

        let decisions = logs.decisions();
        assert_eq!(decisions.len(), 1, "one decision row");
        assert_eq!(decisions[0].outcome, DecisionOutcome::Approved);
        assert_eq!(decisions[0].decided_by, "operatorA");
        assert_eq!(decisions[0].level, Level::L3);
        assert_eq!(decisions[0].family, "docker restart");
        assert_eq!(decisions[0].target_host, "machineA");
        assert_eq!(decisions[0].agent, "harnessA");
        assert_eq!(decisions[0].grant_ttl, Some(DEFAULT_GRANT_TTL));
        assert_eq!(decisions[0].reason, None);
    }

    #[tokio::test]
    async fn approve_with_failing_log_store_still_reports_honestly() {
        use async_trait::async_trait;
        use engine::ports::LogStore;

        struct FailingLogStore;

        #[async_trait]
        impl LogStore for FailingLogStore {
            async fn append_command(
                &self,
                _record: &engine::model::CommandRecord,
            ) -> Result<(), engine::error::CoreError> {
                Ok(())
            }
            async fn append_decision(
                &self,
                _record: &DecisionRecord,
            ) -> Result<(), engine::error::CoreError> {
                Err(engine::error::CoreError::LogStore("postgres down".into()))
            }
            async fn search(
                &self,
                _filter: &engine::model::LogFilter,
            ) -> Result<Vec<engine::model::CommandRecord>, engine::error::CoreError> {
                Ok(vec![])
            }
            async fn chain_commands(
                &self,
            ) -> Result<
                Vec<engine::hash_chain::ChainEntry<engine::model::CommandRecord>>,
                engine::error::CoreError,
            > {
                Ok(vec![])
            }
            async fn chain_decisions(
                &self,
            ) -> Result<
                Vec<engine::hash_chain::ChainEntry<engine::model::DecisionRecord>>,
                engine::error::CoreError,
            > {
                Ok(vec![])
            }
        }

        let approvals = FakeApprovalStore::default();
        let grants = FakeGrantStore::default();
        let failing = FailingLogStore;
        let request = fixture_request();
        approvals
            .create(&request, Duration::from_secs(300))
            .await
            .expect("create");

        let err = run_approve(&approvals, &grants, &failing, &args(), "", "operatorA")
            .await
            .expect_err("decision journal fails — report it");

        // the grant IS placed — the operator must not be told "success"
        assert!(matches!(err, ApproveError::Store(_)));
        assert_eq!(err.exit_code(), 9);
        assert!(
            grants
                .check("harnessA", "docker restart", "machineA")
                .await
                .unwrap()
                .is_some(),
            "grant was placed before the decision failed"
        );
    }

    #[tokio::test]
    async fn approve_for_other_host_refuses_with_open_request() {
        let approvals = FakeApprovalStore::default();
        let grants = FakeGrantStore::default();
        let logs = FakeLogStore::default();
        let request = fixture_request();
        approvals
            .create(&request, Duration::from_secs(300))
            .await
            .expect("create");

        // same agent+family, other host — the request does not match
        let orphan = ApproveArgs {
            agent: "harnessA".into(),
            family: "docker restart".into(),
            host: "machineB".into(),
        };
        let err = run_approve(&approvals, &grants, &logs, &orphan, "", "operatorA")
            .await
            .expect_err("other host — refuse");
        assert!(matches!(err, ApproveError::Refused(_)));
        assert_eq!(err.exit_code(), 6);
        assert!(logs.decisions().is_empty());
    }

    #[tokio::test]
    async fn approve_stale_request_journals_expired_and_refuses_before_grant() {
        let clock = Arc::new(fakes::FakeClock::default());
        let approvals = FakeApprovalStore::with_clock(clock.clone());
        let grants = FakeGrantStore::default();
        let logs = FakeLogStore::default();
        approvals
            .create(&fixture_request(), Duration::from_secs(300))
            .await
            .expect("create");
        clock.advance(Duration::from_secs(301));

        let err = run_approve(&approvals, &grants, &logs, &args(), "", "operatorA")
            .await
            .expect_err("stale — refuse");

        assert!(matches!(err, ApproveError::Refused(_)));
        assert_eq!(err.exit_code(), 6);
        assert_eq!(err.message(), "request expired — resubmit the command");
        assert!(
            grants
                .check("harnessA", "docker restart", "machineA")
                .await
                .unwrap()
                .is_none(),
            "no grant on a stale request"
        );
        let decisions = logs.decisions();
        assert_eq!(decisions.len(), 1, "one decision row");
        assert_eq!(decisions[0].outcome, DecisionOutcome::Expired);
        assert_eq!(decisions[0].decided_by, "timeout");
    }

    /// The by-id path exactly as the CLI wiring runs it: resolve the id to
    /// its scope, approve that scope — request AND mapping must both close.
    #[tokio::test]
    async fn approve_by_id_resolves_scope_and_deletes_request_and_mapping() {
        let approvals = FakeApprovalStore::default();
        let grants = FakeGrantStore::default();
        let logs = FakeLogStore::default();
        let mut request = fixture_request();
        request.id = Some("a7f2-9c3d".into());
        approvals
            .create(&request, Duration::from_secs(300))
            .await
            .expect("create");
        approvals
            .mapping_create("a7f2-9c3d", "harnessA", "docker restart", "machineA")
            .await
            .expect("mapping");

        let (id, agent, family, host) =
            crate::resolve_scope(&approvals, "approve", &["a7f2-9c3d".into()])
                .await
                .expect("id resolves to its scope");
        assert_eq!(id.as_deref(), Some("a7f2-9c3d"));
        let args = ApproveArgs {
            agent: agent.clone(),
            family: family.clone(),
            host: host.clone(),
        };
        run_approve(&approvals, &grants, &logs, &args, "", "operatorA")
            .await
            .expect("approve by id");

        assert!(
            grants
                .check(&agent, &family, &host)
                .await
                .unwrap()
                .is_some(),
            "grant placed on the resolved scope"
        );
        assert!(
            approvals
                .get(&agent, &family, &host)
                .await
                .unwrap()
                .is_none(),
            "the request is deleted"
        );
        assert_eq!(
            approvals.mapping_get("a7f2-9c3d").await.unwrap(),
            None,
            "the id is dead — no double approval"
        );
    }

    /// The legacy scope form on a request that DOES carry an id: the mapping
    /// must die too, or the dead id approves the next request on the scope.
    #[tokio::test]
    async fn approve_by_legacy_scope_still_kills_the_requests_mapping() {
        let approvals = FakeApprovalStore::default();
        let grants = FakeGrantStore::default();
        let logs = FakeLogStore::default();
        let mut request = fixture_request();
        request.id = Some("a7f2-9c3d".into());
        approvals
            .create(&request, Duration::from_secs(300))
            .await
            .expect("create");
        approvals
            .mapping_create("a7f2-9c3d", "harnessA", "docker restart", "machineA")
            .await
            .expect("mapping");

        run_approve(&approvals, &grants, &logs, &args(), "", "operatorA")
            .await
            .expect("approve by scope");

        assert_eq!(
            approvals.mapping_get("a7f2-9c3d").await.unwrap(),
            None,
            "the id is dead even though the operator never typed it"
        );
    }

    #[tokio::test]
    async fn approve_by_unknown_id_refuses_and_places_nothing() {
        let approvals = FakeApprovalStore::default();
        let grants = FakeGrantStore::default();
        let logs = FakeLogStore::default();

        let err = crate::resolve_scope(&approvals, "approve", &["dead-beef".into()])
            .await
            .expect_err("unknown id — refuse");
        assert!(matches!(err, ApproveError::Refused(_)));
        assert_eq!(err.exit_code(), 6);
        assert!(
            grants
                .check("harnessA", "docker restart", "machineA")
                .await
                .unwrap()
                .is_none(),
            "nothing placed for an id that resolves to nothing"
        );
        assert!(logs.decisions().is_empty(), "nothing journaled");
    }

    #[tokio::test]
    async fn approve_wrong_arity_is_a_usage_error() {
        let approvals = FakeApprovalStore::default();
        let err = crate::resolve_scope(
            &approvals,
            "approve",
            &["harnessA".into(), "docker restart".into()],
        )
        .await
        .expect_err("two positionals — usage");
        assert!(matches!(err, ApproveError::Usage(_)));
        assert_eq!(err.exit_code(), 2);
        assert!(err
            .message()
            .contains("agentgate approve <request-id> | <agent> <family> <host>"));
    }
}
