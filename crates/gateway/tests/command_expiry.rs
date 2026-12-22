mod harness;
use application::ports::ApprovalStore;
use domain::error::CoreError;
use domain::model::{CommandStatus, DecisionOutcome};
use fixtures::{keypair, sign};
use harness::command::{
    config_for, config_for_pinned, harness, harness_with_clock, post, request_body,
};
use memory::{MemoryApprovalStore, MemoryClock};
use std::sync::Arc;
use std::time::Duration;

#[tokio::test]
async fn stale_request_journals_expired_and_repends_fresh() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["cat"]);
    let clock = Arc::new(MemoryClock::default());
    let harness = harness_with_clock(config, clock.clone());
    let body = request_body("cat /etc/passwd", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (_, first) = post(&harness, &body, Some(&sig)).await;
    assert_eq!(first["code_retour"], 7);

    clock.advance(Duration::from_secs(301));
    let (_, second) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(second["statut"], "pending");
    assert_eq!(second["code_retour"], 7);
    // the old request is gone; the fresh one carries the same scope
    let requests = harness.requests.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].family, "cat");
    assert_eq!(requests[0].command_raw, "cat /etc/passwd");
    // the stale request is journaled as expired — for the OLD scope
    let decisions = harness.logs.decisions();
    assert_eq!(decisions.len(), 1, "one decision row");
    assert_eq!(decisions[0].outcome, DecisionOutcome::Expired);
    assert_eq!(decisions[0].decided_by, "timeout");
    assert_eq!(decisions[0].reason, None);
    assert_eq!(decisions[0].agent, "agent1");
    assert_eq!(decisions[0].family, "cat");
    assert_eq!(decisions[0].target_host, "host1");
    assert_eq!(decisions[0].level, domain::model::Level::LReview);
    // both submissions are journaled as pending
    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.status == CommandStatus::Pending));
}

/// Store whose request delete always fails — the stale resubmit must not
/// silently kill the mapping of a request that is still open.
struct FailingDeleteApproval {
    inner: Arc<MemoryApprovalStore>,
}

#[async_trait::async_trait]
impl ApprovalStore for FailingDeleteApproval {
    async fn create(
        &self,
        request: &domain::model::ApprovalRequest,
        ttl: Duration,
    ) -> Result<bool, CoreError> {
        self.inner.create(request, ttl).await
    }
    async fn get(
        &self,
        agent: &str,
        family: &str,
        target_host: &str,
    ) -> Result<Option<(domain::model::ApprovalRequest, bool)>, CoreError> {
        self.inner.get(agent, family, target_host).await
    }
    async fn delete(
        &self,
        _agent: &str,
        _family: &str,
        _target_host: &str,
    ) -> Result<(), CoreError> {
        Err(CoreError::RequestStore("redis down".into()))
    }
    async fn mapping_create(
        &self,
        id: &str,
        agent: &str,
        family: &str,
        target_host: &str,
    ) -> Result<bool, CoreError> {
        self.inner
            .mapping_create(id, agent, family, target_host)
            .await
    }
    async fn mapping_get(&self, id: &str) -> Result<Option<(String, String, String)>, CoreError> {
        self.inner.mapping_get(id).await
    }
    async fn list(&self) -> Result<Vec<(domain::model::ApprovalRequest, u64)>, CoreError> {
        self.inner.list().await
    }
    async fn mapping_delete(&self, id: &str) -> Result<(), CoreError> {
        self.inner.mapping_delete(id).await
    }
}

#[tokio::test]
async fn stale_resubmit_with_failing_delete_keeps_the_mapping() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["cat"]);
    let clock = Arc::new(MemoryClock::default());
    let mut harness = harness_with_clock(config, clock.clone());
    let body = request_body("cat /etc/passwd", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (_, first) = post(&harness, &body, Some(&sig)).await;
    assert_eq!(first["code_retour"], 7);
    let old_id = first["id"].as_str().expect("first id").to_string();

    clock.advance(Duration::from_secs(301));
    harness.state.requests = Arc::new(FailingDeleteApproval {
        inner: harness.requests.clone(),
    });
    let (_, second) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(second["statut"], "error");
    assert_eq!(second["code_retour"], 9);
    // the request could not be closed — its id must stay resolvable, the
    // mapping delete must NOT have run after the failed delete
    assert!(
        harness
            .requests
            .mapping_get(&old_id)
            .await
            .expect("get")
            .is_some(),
        "mapping survives a failed stale delete"
    );
}

#[tokio::test]
async fn host_key_change_journals_invalidation_and_repends_fresh() {
    let pair = keypair();
    let config = config_for_pinned("agent1", &pair.public, &["host1"], &["cat"]);
    let mut harness = harness(config);
    let body = request_body("cat /etc/passwd", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (_, first) = post(&harness, &body, Some(&sig)).await;
    assert_eq!(first["code_retour"], 7);
    let old_id = first["id"].as_str().expect("first id").to_string();

    // the rotation happens between the two submissions
    harness
        .state
        .config
        .hosts
        .iter_mut()
        .find(|h| h.host == "host1")
        .unwrap()
        .host_key = "ssh-ed25519 AAAA_NEW_KEY host1".into();

    let (_, second) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(second["statut"], "pending");
    assert_eq!(second["code_retour"], 7);
    // the invalidated request's id dies with it — a lingering mapping to this
    // scope must not resolve, the fresh request carries a fresh id
    assert_eq!(
        harness.requests.mapping_get(&old_id).await.expect("get"),
        None,
        "the old id is un-resolvable after resubmit"
    );
    let new_id = second["id"].as_str().expect("second id").to_string();
    assert_ne!(new_id, old_id, "a fresh request carries a fresh id");
    assert!(
        harness
            .requests
            .mapping_get(&new_id)
            .await
            .expect("get")
            .is_some(),
        "the fresh id resolves"
    );
    let decisions = harness.logs.decisions();
    assert_eq!(decisions.len(), 1, "one decision row");
    assert_eq!(decisions[0].outcome, DecisionOutcome::Denied);
    assert_eq!(decisions[0].decided_by, "invalidation");
    assert_eq!(decisions[0].reason, Some("host key changed".to_string()));
    assert_eq!(decisions[0].family, "cat");
    // the fresh request carries the new pin
    let requests = harness.requests.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].host_key, "ssh-ed25519 AAAA_NEW_KEY host1");
    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.status == CommandStatus::Pending));
}
