mod harness;
use application::decisions::{run_deny, ApproveError};
use application::ports::ApprovalStore;
use domain::model::DecisionOutcome;
use domain::request::REQUEST_TTL;
use harness::decisions::{deny_args, fixture_request};
use memory::{MemoryApprovalStore, MemoryClock, MemoryLogStore};
use std::sync::Arc;
use std::time::Duration;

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
