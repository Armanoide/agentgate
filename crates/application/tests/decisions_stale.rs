mod harness;
use application::decisions::{run_approve, ApproveError};
use application::ports::{ApprovalStore, GrantStore};
use async_trait::async_trait;
use domain::error::CoreError;
use domain::grant::DEFAULT_GRANT_TTL;
use domain::model::{ApprovalRequest, DecisionOutcome};
use domain::request::REQUEST_TTL;
use harness::decisions::{args, fixture_request};
use memory::{MemoryApprovalStore, MemoryClock, MemoryGrantStore, MemoryLogStore};
use std::sync::Arc;
use std::time::Duration;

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
