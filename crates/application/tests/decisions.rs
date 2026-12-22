//! The approve/deny flows against the in-memory adapters — moved with the
//! flows out of the engine. They live here, in `application/tests/`, against the
//! `memory` dev-dependency: there is no `application → memory → application`
//! cycle to work around, the trait objects unify fine in this crate.

use application::decisions::{run_approve, run_deny, ApproveArgs, ApproveError, DenyArgs};
use application::ports::{ApprovalStore, GrantStore, LogStore};
use async_trait::async_trait;
use domain::error::CoreError;
use domain::grant::DEFAULT_GRANT_TTL;
use domain::hash_chain::ChainEntry;
use domain::model::{
    ApprovalRequest, CommandRecord, DecisionOutcome, DecisionRecord, Level, LogFilter,
};
use domain::request::REQUEST_TTL;
use memory::{MemoryApprovalStore, MemoryClock, MemoryGrantStore, MemoryLogStore};
use std::sync::Arc;
use std::time::Duration;

fn fixture_request() -> ApprovalRequest {
    ApprovalRequest {
        id: None,
        agent: "agent1".into(),
        target_host: "host1".into(),
        family: "docker restart".into(),
        level: Level::LDanger,
        command_raw: "docker restart nginx".into(),
        host_key: "".into(),
        created_at: None,
    }
}

fn args() -> ApproveArgs {
    ApproveArgs {
        agent: "agent1".into(),
        family: "docker restart".into(),
        host: "host1".into(),
    }
}

fn deny_args() -> DenyArgs {
    DenyArgs {
        agent: "agent1".into(),
        family: "docker restart".into(),
        host: "host1".into(),
        reason: "out of policy".into(),
    }
}

#[tokio::test]
async fn approve_refuses_without_open_request_and_places_nothing() {
    let approvals = MemoryApprovalStore::default();
    let grants = MemoryGrantStore::default();
    let logs = MemoryLogStore::default();

    let err = run_approve(
        &approvals,
        &grants,
        &logs,
        &args(),
        "",
        "operatorA",
        DEFAULT_GRANT_TTL,
    )
    .await
    .expect_err("no request — refuse");

    assert!(matches!(err, ApproveError::Refused(_)));
    assert_eq!(err.exit_code(), 6);
    assert_eq!(err.message(), "no open request for (agent, family, host)");
    assert_eq!(
        grants
            .check("agent1", "docker restart", "host1")
            .await
            .unwrap(),
        None,
        "no grant without a request"
    );
    assert!(logs.decisions().is_empty(), "no decision without a request");
}

#[tokio::test]
async fn approve_places_grant_and_journals_approved_decision() {
    let approvals = MemoryApprovalStore::default();
    let grants = MemoryGrantStore::default();
    let logs = MemoryLogStore::default();
    approvals
        .create(&fixture_request(), REQUEST_TTL)
        .await
        .expect("create");

    run_approve(
        &approvals,
        &grants,
        &logs,
        &args(),
        "",
        "operatorA",
        DEFAULT_GRANT_TTL,
    )
    .await
    .expect("approve");

    let ttl = grants
        .check("agent1", "docker restart", "host1")
        .await
        .unwrap()
        .expect("grant placed");
    assert!(
        ttl > DEFAULT_GRANT_TTL - Duration::from_secs(10) && ttl <= DEFAULT_GRANT_TTL,
        "grant placed with the 5 min TTL (remaining {ttl:?})"
    );

    let decisions = logs.decisions();
    assert_eq!(decisions.len(), 1, "one decision row");
    assert_eq!(decisions[0].outcome, DecisionOutcome::Approved);
    assert_eq!(decisions[0].decided_by, "operatorA");
    assert_eq!(decisions[0].level, Level::LDanger);
    assert_eq!(decisions[0].grant_ttl, Some(DEFAULT_GRANT_TTL));
    assert_eq!(decisions[0].reason, None);
}

#[tokio::test]
async fn approve_with_failing_log_store_still_reports_honestly() {
    struct FailingLogStore;

    #[async_trait]
    impl LogStore for FailingLogStore {
        async fn append_command(&self, _record: &CommandRecord) -> Result<(), CoreError> {
            Ok(())
        }
        async fn append_decision(&self, _record: &DecisionRecord) -> Result<(), CoreError> {
            Err(CoreError::LogStore("postgres down".into()))
        }
        async fn search(&self, _filter: &LogFilter) -> Result<Vec<CommandRecord>, CoreError> {
            Ok(vec![])
        }
        async fn chain_commands(&self) -> Result<Vec<ChainEntry<CommandRecord>>, CoreError> {
            Ok(vec![])
        }
        async fn chain_decisions(&self) -> Result<Vec<ChainEntry<DecisionRecord>>, CoreError> {
            Ok(vec![])
        }
    }

    let approvals = MemoryApprovalStore::default();
    let grants = MemoryGrantStore::default();
    let failing = FailingLogStore;
    approvals
        .create(&fixture_request(), REQUEST_TTL)
        .await
        .expect("create");

    let err = run_approve(
        &approvals,
        &grants,
        &failing,
        &args(),
        "",
        "operatorA",
        DEFAULT_GRANT_TTL,
    )
    .await
    .expect_err("decision journal fails — report it");

    // the grant IS placed — the operator must not be told "success"
    assert!(matches!(err, ApproveError::Store(_)));
    assert_eq!(err.exit_code(), 9);
    assert!(
        grants
            .check("agent1", "docker restart", "host1")
            .await
            .unwrap()
            .is_some(),
        "grant was placed before the decision failed"
    );
}

#[tokio::test]
async fn approve_for_other_host_refuses_with_open_request() {
    let approvals = MemoryApprovalStore::default();
    let grants = MemoryGrantStore::default();
    let logs = MemoryLogStore::default();
    approvals
        .create(&fixture_request(), REQUEST_TTL)
        .await
        .expect("create");

    // same agent+family, other host — the request does not match
    let orphan = ApproveArgs {
        agent: "agent1".into(),
        family: "docker restart".into(),
        host: "host2".into(),
    };
    let err = run_approve(
        &approvals,
        &grants,
        &logs,
        &orphan,
        "",
        "operatorA",
        DEFAULT_GRANT_TTL,
    )
    .await
    .expect_err("other host — refuse");
    assert!(matches!(err, ApproveError::Refused(_)));
    assert_eq!(err.exit_code(), 6);
    assert!(logs.decisions().is_empty());
}

#[tokio::test]
async fn approve_stale_request_journals_expired_and_refuses_before_grant() {
    let clock = Arc::new(MemoryClock::default());
    let approvals = MemoryApprovalStore::with_clock(clock.clone());
    let grants = MemoryGrantStore::default();
    let logs = MemoryLogStore::default();
    approvals
        .create(&fixture_request(), REQUEST_TTL)
        .await
        .expect("create");
    clock.advance(Duration::from_secs(301));

    let err = run_approve(
        &approvals,
        &grants,
        &logs,
        &args(),
        "",
        "operatorA",
        DEFAULT_GRANT_TTL,
    )
    .await
    .expect_err("stale — refuse");

    assert!(matches!(err, ApproveError::Expired(_)));
    assert_eq!(err.exit_code(), 6);
    assert_eq!(err.message(), "request expired — resubmit the command");
    assert!(
        grants
            .check("agent1", "docker restart", "host1")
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

/// A stale request that carries an id: the guard must kill the mapping too,
/// or the dead id resolves to approve the next request on the scope.
#[tokio::test]
async fn stale_approve_deletes_request_and_its_mapping() {
    let clock = Arc::new(MemoryClock::default());
    let approvals = MemoryApprovalStore::with_clock(clock.clone());
    let grants = MemoryGrantStore::default();
    let logs = MemoryLogStore::default();
    let mut request = fixture_request();
    request.id = Some("a7f2-9c3d".into());
    approvals
        .create(&request, REQUEST_TTL)
        .await
        .expect("create");
    approvals
        .mapping_create("a7f2-9c3d", "agent1", "docker restart", "host1")
        .await
        .expect("mapping");
    clock.advance(Duration::from_secs(301));

    let err = run_approve(
        &approvals,
        &grants,
        &logs,
        &args(),
        "",
        "operatorA",
        DEFAULT_GRANT_TTL,
    )
    .await
    .expect_err("expired — refuse");

    assert!(matches!(err, ApproveError::Expired(_)));
    assert_eq!(
        approvals.mapping_get("a7f2-9c3d").await.unwrap(),
        None,
        "the dead id is un-resolvable"
    );
    assert!(
        approvals
            .get("agent1", "docker restart", "host1")
            .await
            .unwrap()
            .is_none(),
        "the request is deleted"
    );
}

/// Store whose mapping delete always fails — the stale guard must still
/// report Expired, not turn a closed request into a Store error.
struct FailingMappingDelete(Arc<MemoryApprovalStore>);

#[async_trait]
impl ApprovalStore for FailingMappingDelete {
    async fn create(&self, request: &ApprovalRequest, ttl: Duration) -> Result<bool, CoreError> {
        self.0.create(request, ttl).await
    }
    async fn get(
        &self,
        agent: &str,
        family: &str,
        target_host: &str,
    ) -> Result<Option<(ApprovalRequest, bool)>, CoreError> {
        self.0.get(agent, family, target_host).await
    }
    async fn delete(&self, agent: &str, family: &str, target_host: &str) -> Result<(), CoreError> {
        self.0.delete(agent, family, target_host).await
    }
    async fn mapping_create(
        &self,
        id: &str,
        agent: &str,
        family: &str,
        target_host: &str,
    ) -> Result<bool, CoreError> {
        self.0.mapping_create(id, agent, family, target_host).await
    }
    async fn mapping_get(&self, id: &str) -> Result<Option<(String, String, String)>, CoreError> {
        self.0.mapping_get(id).await
    }
    async fn list(&self) -> Result<Vec<(ApprovalRequest, u64)>, CoreError> {
        self.0.list().await
    }
    async fn mapping_delete(&self, _id: &str) -> Result<(), CoreError> {
        Err(CoreError::RequestStore("redis down".into()))
    }
}

#[tokio::test]
async fn stale_approve_survives_failing_mapping_delete() {
    let clock = Arc::new(MemoryClock::default());
    let inner = Arc::new(MemoryApprovalStore::with_clock(clock.clone()));
    let approvals = FailingMappingDelete(inner.clone());
    let grants = MemoryGrantStore::default();
    let logs = MemoryLogStore::default();
    let mut request = fixture_request();
    request.id = Some("a7f2-9c3d".into());
    inner.create(&request, REQUEST_TTL).await.expect("create");
    inner
        .mapping_create("a7f2-9c3d", "agent1", "docker restart", "host1")
        .await
        .expect("mapping");
    clock.advance(Duration::from_secs(301));

    let err = run_approve(
        &approvals,
        &grants,
        &logs,
        &args(),
        "",
        "operatorA",
        DEFAULT_GRANT_TTL,
    )
    .await
    .expect_err("expired — refuse");

    assert!(
        matches!(err, ApproveError::Expired(_)),
        "not Store: {err:?}"
    );
    assert_eq!(err.exit_code(), 6);
    assert!(
        inner
            .get("agent1", "docker restart", "host1")
            .await
            .unwrap()
            .is_none(),
        "the request is closed despite the mapping failure"
    );
    assert!(
        inner.mapping_get("a7f2-9c3d").await.unwrap().is_some(),
        "the mapping lingers — harmless, the id-match guard refuses it"
    );
}

/// A request that carries an id: approving its scope must kill the mapping
/// too, or the dead id resolves to approve the next request on the scope.
#[tokio::test]
async fn approve_kills_the_requests_mapping_whatever_the_operator_typed() {
    let approvals = MemoryApprovalStore::default();
    let grants = MemoryGrantStore::default();
    let logs = MemoryLogStore::default();
    let mut request = fixture_request();
    request.id = Some("a7f2-9c3d".into());
    approvals
        .create(&request, REQUEST_TTL)
        .await
        .expect("create");
    approvals
        .mapping_create("a7f2-9c3d", "agent1", "docker restart", "host1")
        .await
        .expect("mapping");

    run_approve(
        &approvals,
        &grants,
        &logs,
        &args(),
        "",
        "operatorA",
        DEFAULT_GRANT_TTL,
    )
    .await
    .expect("approve");

    assert!(grants
        .check("agent1", "docker restart", "host1")
        .await
        .unwrap()
        .is_some());
    assert_eq!(
        approvals.mapping_get("a7f2-9c3d").await.unwrap(),
        None,
        "the id is dead with the request"
    );
}

#[tokio::test]
async fn deny_journals_denial_with_motif_and_closes_request() {
    let approvals = MemoryApprovalStore::default();
    let logs = MemoryLogStore::default();
    approvals
        .create(&fixture_request(), REQUEST_TTL)
        .await
        .expect("create");

    run_deny(&approvals, &logs, &deny_args(), "", "operatorA")
        .await
        .expect("deny");

    let decisions = logs.decisions();
    assert_eq!(decisions.len(), 1, "one decision row");
    assert_eq!(decisions[0].outcome, DecisionOutcome::Denied);
    assert_eq!(decisions[0].decided_by, "operatorA");
    assert_eq!(decisions[0].reason, Some("out of policy".to_string()));
    assert_eq!(decisions[0].grant_ttl, None);
    assert!(
        approvals
            .get("agent1", "docker restart", "host1")
            .await
            .unwrap()
            .is_none(),
        "the request is deleted"
    );
}

#[tokio::test]
async fn deny_refuses_without_open_request_and_journals_nothing() {
    let approvals = MemoryApprovalStore::default();
    let logs = MemoryLogStore::default();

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
    let clock = Arc::new(MemoryClock::default());
    let approvals = MemoryApprovalStore::with_clock(clock.clone());
    let logs = MemoryLogStore::default();
    approvals
        .create(&fixture_request(), REQUEST_TTL)
        .await
        .expect("create");
    clock.advance(Duration::from_secs(301));

    let err = run_deny(&approvals, &logs, &deny_args(), "", "operatorA")
        .await
        .expect_err("stale — refuse");

    assert!(matches!(err, ApproveError::Expired(_)));
    assert_eq!(err.exit_code(), 6);
    assert_eq!(err.message(), "request expired — resubmit the command");
    let decisions = logs.decisions();
    assert_eq!(decisions.len(), 1, "one decision row");
    assert_eq!(decisions[0].outcome, DecisionOutcome::Expired);
    assert_eq!(decisions[0].decided_by, "timeout");
    assert!(
        approvals
            .get("agent1", "docker restart", "host1")
            .await
            .unwrap()
            .is_none(),
        "the stale request is deleted"
    );
}

#[tokio::test]
async fn deny_with_changed_host_key_journals_invalidation_and_refuses() {
    let approvals = MemoryApprovalStore::default();
    let logs = MemoryLogStore::default();
    let mut request = fixture_request();
    request.host_key = "ssh-ed25519 AAAA_OLD host1".into();
    approvals
        .create(&request, REQUEST_TTL)
        .await
        .expect("create");

    let err = run_deny(
        &approvals,
        &logs,
        &deny_args(),
        "ssh-ed25519 AAAA_NEW host1",
        "operatorA",
    )
    .await
    .expect_err("pin mismatch — refuse");

    assert!(matches!(err, ApproveError::Expired(_)));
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
            .get("agent1", "docker restart", "host1")
            .await
            .unwrap()
            .is_none(),
        "the invalidated request is deleted"
    );
}

/// A denied request that carries an id: the mapping must die too.
#[tokio::test]
async fn deny_kills_the_requests_mapping_whatever_the_operator_typed() {
    let approvals = MemoryApprovalStore::default();
    let logs = MemoryLogStore::default();
    let mut request = fixture_request();
    request.id = Some("b1c2-d3e4".into());
    approvals
        .create(&request, REQUEST_TTL)
        .await
        .expect("create");
    approvals
        .mapping_create("b1c2-d3e4", "agent1", "docker restart", "host1")
        .await
        .expect("mapping");

    run_deny(&approvals, &logs, &deny_args(), "", "operatorA")
        .await
        .expect("deny");

    assert_eq!(
        approvals.mapping_get("b1c2-d3e4").await.unwrap(),
        None,
        "the id is dead after the denial"
    );
}
