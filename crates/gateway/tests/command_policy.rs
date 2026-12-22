mod harness;
use application::ports::GrantStore;
use axum::http::StatusCode;
use domain::error::CoreError;
use domain::model::{CommandStatus, Grant};
use fixtures::{keypair, sign};
use harness::command::{
    config_for, config_for_pinned, harness, harness_with_clock, harness_with_grants, post,
    request_body,
};
use memory::MemoryClock;
use std::sync::Arc;
use std::time::Duration;

#[tokio::test]
async fn unauthorized_agent_on_host_is_refused_and_journaled() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host2"], &["df"]);
    let harness = harness(config);
    let body = request_body("df -h", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 6);
    assert!(
        json["raison"].as_str().unwrap().contains("not authorized"),
        "{json}"
    );

    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].agent, "agent1");
    assert_eq!(rows[0].target_host, "host1");
    assert_eq!(rows[0].status, CommandStatus::Denied);
    assert_eq!(rows[0].exit_code, None);
    assert_eq!(rows[0].decision_id, None);
    assert!(harness.logs.decisions().is_empty());
}

#[tokio::test]
async fn forbidden_ldanger_refuses_immediately_without_creating_a_request() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["rm"]);
    let harness = harness(config);
    let body = request_body("rm -rf /", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 6);
    assert!(
        harness.requests.requests().is_empty(),
        "forbidden commands create no request"
    );
    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, CommandStatus::Denied);
}

#[tokio::test]
async fn outside_write_list_refused_even_with_nearby_grant() {
    // A write-list refusal must not be unlocked by a grant for a nearby family —
    // the matrix rejects before the grant is consulted.
    let pair = keypair();
    let config = config_for_pinned("agent1", &pair.public, &["host1"], &["docker restart"]);
    let harness = harness(config);
    harness
        .grants
        .put(
            &Grant {
                agent: "agent1".into(),
                family: "docker stop".into(),
                target_host: "host1".into(),
            },
            std::time::Duration::from_secs(3600),
        )
        .await
        .expect("grant");
    let body = request_body("systemctl stop nginx", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 6);
    assert!(
        harness.requests.requests().is_empty(),
        "no request for a write-list-refusing command"
    );
    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, CommandStatus::Denied);
}

#[tokio::test]
async fn grant_check_failure_fails_closed() {
    struct FailingGrantStore;
    #[async_trait::async_trait]
    impl GrantStore for FailingGrantStore {
        async fn put(&self, _grant: &Grant, _ttl: Duration) -> Result<(), CoreError> {
            Err(CoreError::GrantStore("injected failure".into()))
        }
        async fn check(
            &self,
            _agent: &str,
            _family: &str,
            _target_host: &str,
        ) -> Result<Option<Duration>, CoreError> {
            Err(CoreError::GrantStore("injected failure".into()))
        }
        async fn list(&self) -> Result<Vec<(Grant, Duration)>, CoreError> {
            Err(CoreError::GrantStore("injected failure".into()))
        }
        async fn revoke(
            &self,
            _agent: &str,
            _family: &str,
            _target_host: &str,
        ) -> Result<bool, CoreError> {
            Err(CoreError::GrantStore("injected failure".into()))
        }
    }

    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["cat"]);
    let harness = harness_with_grants(config, Arc::new(FailingGrantStore));
    let body = request_body("cat /etc/passwd", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    // fail-closed: Redis failure must not degrade to "no grant"
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(json["statut"], "error");
    assert_eq!(json["code_retour"], 9);
    assert!(
        harness.requests.requests().is_empty(),
        "no request on fail-closed"
    );
    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1, "the attempt is audited");
    assert_eq!(rows[0].status, CommandStatus::Denied);
}

#[tokio::test]
async fn forbidden_pattern_is_refused_before_approval_and_journaled_denied() {
    // A registered key authorizes nothing past the forbidden patterns: the
    // refusal is definitive, so no approval request is ever created.
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["df"]);
    let harness = harness(config);
    let body = request_body("rm -rf /", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["statut"], "refused");
    assert_eq!(json["code_retour"], 6);
    assert!(
        json["raison"].as_str().unwrap().contains("forbidden"),
        "{json}"
    );

    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, CommandStatus::Denied);
    assert_eq!(rows[0].level, domain::model::Level::LDanger);
    assert!(harness.logs.decisions().is_empty());
}

#[tokio::test]
async fn host_pin_matches_full_strings_only() {
    let pair = keypair();
    // allowed on host1:2222, pinned only on "host1" — a partial match must not
    // bind the signer to host1's key for a different target string
    let mut config = config_for("agent1", &pair.public, &["host1:2222"], &["docker restart"]);
    config.hosts.push(domain::config::HostConfig {
        host: "host1".into(),
        host_key: "ssh-ed25519 AAAA_PINNED host1".into(),
    });
    let harness = harness(config);
    harness
        .grants
        .put(
            &Grant {
                agent: "agent1".into(),
                family: "docker restart".into(),
                target_host: "host1:2222".into(),
            },
            std::time::Duration::from_secs(3600),
        )
        .await
        .expect("grant");
    // the grant covers "host1:2222" exactly — honored — but the pin in
    // config is "host1": the signer must bind to the exact target's key.
    // A different string must not fall back to another host's pin.
    let body = request_body("docker restart nginx", "host1:2222", "agent");
    let sig = sign(&pair.key, body.as_bytes());

    let (status, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(json["statut"], "error");
    assert_eq!(json["code_retour"], 9);
    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1, "the refusal is audited");
    assert_eq!(rows[0].status, CommandStatus::Denied);
}

#[tokio::test]
async fn grant_expired_at_submit_pends_approval_without_executing() {
    let pair = keypair();
    let config = config_for("agent1", &pair.public, &["host1"], &["docker restart"]);
    let clock = Arc::new(MemoryClock::default());
    let harness = harness_with_clock(config, clock.clone());
    harness
        .grants
        .put(
            &Grant {
                agent: "agent1".into(),
                family: "docker restart".into(),
                target_host: "host1".into(),
            },
            Duration::from_secs(2 * 60 * 60),
        )
        .await
        .expect("grant");
    clock.advance(Duration::from_secs(2 * 60 * 60 + 1));

    let body = request_body("docker restart nginx", "host1", "agent");
    let sig = sign(&pair.key, body.as_bytes());
    let (_, json) = post(&harness, &body, Some(&sig)).await;

    assert_eq!(json["statut"], "pending");
    assert_eq!(json["code_retour"], 7);
    let rows = harness.logs.commands();
    assert_eq!(rows.len(), 1, "one journaled row");
    assert_eq!(rows[0].status, CommandStatus::Pending, "no execution");
    assert!(harness.logs.decisions().is_empty());
    let requests = harness.requests.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].family, "docker restart");
}
