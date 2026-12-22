mod harness;
use application::ports::ApprovalStore;
use domain::model::DecisionOutcome;
use fixtures::{keypair, sign_ns};
use gateway::auth::DECISION_NAMESPACE;
use harness::decision::{
    config_for, decision_body, harness_with_clock, open_request, post_decision,
};
use memory::MemoryClock;
use std::sync::Arc;
use std::time::Duration;

#[tokio::test]
async fn stale_answer_answers_expired_and_deletes_request_and_mapping() {
    let pair = keypair();
    let clock = Arc::new(MemoryClock::default());
    let harness = harness_with_clock(config_for("agent1", &pair.public, true), clock.clone());
    let id = open_request(&harness, &pair).await;
    clock.advance(Duration::from_secs(301));

    let body = decision_body(&id, "approve", "operatorA", None);
    let sig = sign_ns(&pair.key, body.as_bytes(), DECISION_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(json["statut"], "expired");
    assert_eq!(json["code_retour"], 6);
    assert_eq!(json["raison"], "request expired — resubmit the command");
    assert!(
        harness
            .grants
            .check("agent1", "docker restart", "host1")
            .await
            .unwrap()
            .is_none(),
        "no grant on a stale request"
    );
    let decisions = harness.logs.decisions();
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].outcome, DecisionOutcome::Expired);
    assert_eq!(decisions[0].decided_by, "timeout");
    assert!(harness
        .requests
        .get("agent1", "docker restart", "host1")
        .await
        .unwrap()
        .is_none());
    assert_eq!(harness.requests.mapping_get(&id).await.unwrap(), None);
}

#[tokio::test]
async fn host_key_change_answers_expired_and_journals_invalidation() {
    let pair = keypair();
    let clock = Arc::new(MemoryClock::default());
    let mut harness = harness_with_clock(config_for("agent1", &pair.public, true), clock);
    let id = open_request(&harness, &pair).await;

    harness
        .state
        .config
        .hosts
        .iter_mut()
        .find(|h| h.host == "host1")
        .unwrap()
        .host_key = "ssh-ed25519 AAAA_NEW host1".into();

    let body = decision_body(&id, "approve", "operatorA", None);
    let sig = sign_ns(&pair.key, body.as_bytes(), DECISION_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(json["statut"], "expired");
    assert_eq!(
        json["raison"],
        "host key changed since the request — re-approve"
    );
    let decisions = harness.logs.decisions();
    assert_eq!(decisions[0].outcome, DecisionOutcome::Denied);
    assert_eq!(decisions[0].decided_by, "invalidation");
}
