mod harness;
use application::ports::{ApprovalStore, GrantStore};
use axum::http::StatusCode;
use domain::error::CoreError;
use domain::grant::DEFAULT_GRANT_TTL;
use domain::model::{DecisionOutcome, Grant};
use fixtures::{keypair, sign_ns};
use gateway::auth::DECISION_NAMESPACE;
use harness::decision::{
    config_for, decision_body, harness_with_clock, open_request, post_decision,
};
use memory::MemoryClock;
use std::sync::Arc;
use std::time::Duration;

#[tokio::test]
async fn approve_resolves_scope_places_grant_and_closes_request_and_mapping() {
    let pair = keypair();
    let harness = harness_with_clock(
        config_for("agent1", &pair.public, true),
        Arc::new(MemoryClock::default()),
    );
    let id = open_request(&harness, &pair).await;

    let body = decision_body(&id, "approve", "operatorA", None);
    let sig = sign_ns(&pair.key, body.as_bytes(), DECISION_NAMESPACE);
    let (status, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "granted");
    assert_eq!(json["code_retour"], 0);
    assert!(json.get("raison").is_none(), "no raison on success: {json}");

    let ttl = harness
        .grants
        .check("agent1", "docker restart", "host1")
        .await
        .expect("grant check")
        .expect("grant placed on the resolved scope");
    assert!(ttl <= DEFAULT_GRANT_TTL, "5 min TTL: {ttl:?}");

    let decisions = harness.logs.decisions();
    assert_eq!(decisions.len(), 1, "one decision row");
    assert_eq!(decisions[0].outcome, DecisionOutcome::Approved);
    assert_eq!(decisions[0].decided_by, "operatorA");

    assert!(harness
        .requests
        .get("agent1", "docker restart", "host1")
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        harness.requests.mapping_get(&id).await.unwrap(),
        None,
        "the id is dead — no double approval"
    );
}

#[tokio::test]
async fn deny_journals_denied_with_motif_and_closes_request_and_mapping() {
    let pair = keypair();
    let harness = harness_with_clock(
        config_for("agent1", &pair.public, true),
        Arc::new(MemoryClock::default()),
    );
    let id = open_request(&harness, &pair).await;

    let body = decision_body(&id, "deny", "operatorA", Some("out of policy"));
    let sig = sign_ns(&pair.key, body.as_bytes(), DECISION_NAMESPACE);
    let (status, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "denied");
    assert_eq!(json["raison"], "out of policy");
    assert_eq!(json["code_retour"], 0);

    let decisions = harness.logs.decisions();
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].outcome, DecisionOutcome::Denied);
    assert_eq!(decisions[0].decided_by, "operatorA");
    assert_eq!(decisions[0].reason, Some("out of policy".to_string()));
    assert!(harness
        .requests
        .get("agent1", "docker restart", "host1")
        .await
        .unwrap()
        .is_none());
    assert_eq!(harness.requests.mapping_get(&id).await.unwrap(), None);
}

#[tokio::test]
async fn deny_without_reason_is_refused() {
    let pair = keypair();
    let harness = harness_with_clock(
        config_for("agent1", &pair.public, true),
        Arc::new(MemoryClock::default()),
    );
    let id = open_request(&harness, &pair).await;

    let body = decision_body(&id, "deny", "operatorA", None);
    let sig = sign_ns(&pair.key, body.as_bytes(), DECISION_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(json["statut"], "refused");
    assert_eq!(json["raison"], "deny requires a reason");
    assert_eq!(json["code_retour"], 6);
    assert!(harness.logs.decisions().is_empty(), "nothing journaled");
}

#[tokio::test]
async fn approve_refused_when_the_open_request_is_already_gone() {
    let pair = keypair();
    let harness = harness_with_clock(
        config_for("agent1", &pair.public, true),
        Arc::new(MemoryClock::default()),
    );
    let id = open_request(&harness, &pair).await;
    // the request dies but the mapping lingers (store race) — refuse honestly
    harness
        .requests
        .delete("agent1", "docker restart", "host1")
        .await
        .expect("delete");

    let body = decision_body(&id, "approve", "operatorA", None);
    let sig = sign_ns(&pair.key, body.as_bytes(), DECISION_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(json["statut"], "refused");
    assert_eq!(json["raison"], "no open request");
    assert_eq!(json["code_retour"], 6);
}

#[tokio::test]
async fn empty_decided_by_claim_is_overridden_by_operator_identity() {
    let pair = keypair();
    let harness = harness_with_clock(
        config_for("agent1", &pair.public, true),
        Arc::new(MemoryClock::default()),
    );
    let id = open_request(&harness, &pair).await;

    let body = decision_body(&id, "approve", "", None);
    let sig = sign_ns(&pair.key, body.as_bytes(), DECISION_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(json["statut"], "granted");
    assert_eq!(harness.logs.decisions()[0].decided_by, "operatorA");
}

#[tokio::test]
async fn body_decided_by_cannot_impersonate_another_operator() {
    let pair = keypair();
    let harness = harness_with_clock(
        config_for("agent1", &pair.public, true),
        Arc::new(MemoryClock::default()),
    );
    let id = open_request(&harness, &pair).await;

    let body = decision_body(&id, "approve", "mallory", None);
    let sig = sign_ns(&pair.key, body.as_bytes(), DECISION_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(json["statut"], "granted");
    let decisions = harness.logs.decisions();
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].decided_by, "operatorA");
}

#[tokio::test]
async fn deny_with_blank_reason_is_refused_like_no_reason() {
    let pair = keypair();
    let harness = harness_with_clock(
        config_for("agent1", &pair.public, true),
        Arc::new(MemoryClock::default()),
    );
    let id = open_request(&harness, &pair).await;

    // reason present but blank — the fail-closed gate holds, same message
    let body = decision_body(&id, "deny", "operatorA", Some(""));
    let sig = sign_ns(&pair.key, body.as_bytes(), DECISION_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(json["statut"], "refused");
    assert_eq!(json["raison"], "deny requires a reason");
    assert_eq!(json["code_retour"], 6);
    assert!(harness.logs.decisions().is_empty(), "nothing journaled");
}

/// A backend store failure on approve is refused with code 9 — nothing placed.
#[tokio::test]
async fn store_failure_on_approve_is_refused_with_code_nine_and_places_nothing() {
    struct FailingGrantStore;
    #[async_trait::async_trait]
    impl GrantStore for FailingGrantStore {
        async fn put(&self, _grant: &Grant, _ttl: Duration) -> Result<(), CoreError> {
            Err(CoreError::GrantStore("redis down".into()))
        }
        async fn check(
            &self,
            _agent: &str,
            _family: &str,
            _target_host: &str,
        ) -> Result<Option<Duration>, CoreError> {
            Ok(None)
        }
        async fn list(&self) -> Result<Vec<(Grant, Duration)>, CoreError> {
            Ok(Vec::new())
        }
        async fn revoke(
            &self,
            _agent: &str,
            _family: &str,
            _target_host: &str,
        ) -> Result<bool, CoreError> {
            Ok(false)
        }
    }

    let pair = keypair();
    let mut harness = harness_with_clock(
        config_for("agent1", &pair.public, true),
        Arc::new(MemoryClock::default()),
    );
    let id = open_request(&harness, &pair).await;
    // swap in a grant store that cannot place — the decision must refuse, honestly
    harness.state.grants = Arc::new(FailingGrantStore);

    let body = decision_body(&id, "approve", "operatorA", None);
    let sig = sign_ns(&pair.key, body.as_bytes(), DECISION_NAMESPACE);
    let (_, json) = post_decision(&harness, &body, Some(&sig)).await;

    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 9);
    assert!(
        harness.logs.decisions().is_empty(),
        "nothing journaled — the grant was never placed"
    );
}
