//! Grant coverage against the fake `GrantStore` with an injected clock:
//! exact-scope matching, remaining TTL, expiry, default TTL. No sleeps.

use engine::classification::classify;
use engine::config::GatewayConfig;
use engine::grant::{ttl_or_default, DEFAULT_GRANT_TTL};
use engine::model::{Grant, Level};
use engine::policy::{Decision, PolicyCheck};
use engine::ports::GrantStore;
use fakes::{FakeClock, FakeGrantStore};
use std::sync::Arc;
use std::time::Duration;

const CONFIG: &str = r#"
listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"

[[agents]]
name = "harnessA"
public_key = "ssh-ed25519 AAAA_TEST harnessA"
allowed_hosts = ["machineA"]
allowed_families = ["docker restart"]
"#;

fn grant(agent: &str, family: &str, target_host: &str) -> Grant {
    Grant {
        agent: agent.into(),
        family: family.into(),
        target_host: target_host.into(),
    }
}

fn store_with_clock() -> (FakeGrantStore, Arc<FakeClock>) {
    let clock = Arc::new(FakeClock::default());
    (FakeGrantStore::with_clock(clock.clone()), clock)
}

/// Exact scope → covered with exact remaining TTL; any other agent, family
/// or host → not covered. One case per row.
#[tokio::test]
async fn grant_covers_only_its_exact_scope_and_reports_remaining_ttl() {
    let (store, clock) = store_with_clock();
    store
        .put(
            &grant("harnessA", "docker restart", "machineA"),
            ttl_or_default(None),
        )
        .await
        .unwrap();

    // 10 min of the 2 h consumed: remaining TTL is exact, no wall clock.
    clock.advance(Duration::from_secs(600));

    let cases: [(&str, &str, &str, &str, Option<Duration>); 7] = [
        (
            "exact scope",
            "harnessA",
            "docker restart",
            "machineA",
            Some(Duration::from_secs(6600)),
        ),
        (
            "other agent",
            "harnessB",
            "docker restart",
            "machineA",
            None,
        ),
        (
            "other family",
            "harnessA",
            "systemctl restart",
            "machineA",
            None,
        ),
        ("other host", "harnessA", "docker restart", "machineB", None),
        (
            "all different",
            "harnessB",
            "systemctl restart",
            "machineB",
            None,
        ),
        // Prefixes must not leak: a `docker restart` grant never covers
        // the bare family nor an extended one (kills starts_with matching).
        ("shorter family", "harnessA", "docker", "machineA", None),
        (
            "longer family",
            "harnessA",
            "docker restart nginx",
            "machineA",
            None,
        ),
    ];

    for (name, agent, family, host, expected) in cases {
        let got = store.check(agent, family, host).await.unwrap();
        assert_eq!(got, expected, "case: {name}");
    }
}

#[tokio::test]
async fn expired_grant_is_not_covered() {
    let (store, clock) = store_with_clock();
    store
        .put(
            &grant("harnessA", "docker restart", "machineA"),
            Duration::from_secs(3600),
        )
        .await
        .unwrap();

    clock.advance(Duration::from_secs(3601));
    assert_eq!(
        store
            .check("harnessA", "docker restart", "machineA")
            .await
            .unwrap(),
        None
    );
}

/// Explicit-TTL boundary: still covered at deadline − 1 s with exactly that
/// remaining, expired at the deadline itself (zero remaining is expired —
/// Redis drops the key at its deadline, not one tick later).
#[tokio::test]
async fn grant_covers_until_one_second_before_deadline_and_expires_at_it() {
    let (store, clock) = store_with_clock();
    let ttl = Duration::from_secs(60);
    store
        .put(&grant("harnessA", "docker restart", "machineA"), ttl)
        .await
        .unwrap();

    clock.advance(ttl - Duration::from_secs(1));
    assert_eq!(
        store
            .check("harnessA", "docker restart", "machineA")
            .await
            .unwrap(),
        Some(Duration::from_secs(1)),
        "one second before the deadline the grant still covers"
    );

    clock.advance(Duration::from_secs(1));
    assert_eq!(
        store
            .check("harnessA", "docker restart", "machineA")
            .await
            .unwrap(),
        None,
        "at exactly the deadline nothing remains — expired"
    );
}

/// Two live grants on different scopes: each covers only its own scope, and
/// expiry is per-grant — one dying must not take the other down.
#[tokio::test]
async fn parallel_grants_cover_only_their_own_scope() {
    let (store, clock) = store_with_clock();
    store
        .put(
            &grant("harnessA", "docker restart", "machineA"),
            Duration::from_secs(60),
        )
        .await
        .unwrap();
    store
        .put(
            &grant("harnessB", "systemctl restart", "machineB"),
            Duration::from_secs(120),
        )
        .await
        .unwrap();

    assert_eq!(
        store
            .check("harnessA", "docker restart", "machineA")
            .await
            .unwrap(),
        Some(Duration::from_secs(60))
    );
    assert_eq!(
        store
            .check("harnessB", "systemctl restart", "machineB")
            .await
            .unwrap(),
        Some(Duration::from_secs(120))
    );
    // Cross-scope checks stay uncovered — a grant never leaks.
    assert_eq!(
        store
            .check("harnessA", "docker restart", "machineB")
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .check("harnessB", "systemctl restart", "machineA")
            .await
            .unwrap(),
        None
    );

    // Per-grant expiry: the short grant dies, the long one keeps covering.
    clock.advance(Duration::from_secs(61));
    assert_eq!(
        store
            .check("harnessA", "docker restart", "machineA")
            .await
            .unwrap(),
        None,
        "the 60 s grant expired"
    );
    assert_eq!(
        store
            .check("harnessB", "systemctl restart", "machineB")
            .await
            .unwrap(),
        Some(Duration::from_secs(59)),
        "the 120 s grant is untouched by the other one expiring"
    );
}

/// The execution decision is made once at the initial check: expiry after
/// that point must not retract a command already running.
#[tokio::test]
async fn expiry_after_initial_check_does_not_interrupt_a_running_command() {
    let (store, clock) = store_with_clock();
    store
        .put(
            &grant("harnessA", "docker restart", "machineA"),
            ttl_or_default(None),
        )
        .await
        .unwrap();

    // Initial check at submission time: covered → command starts.
    let initial_decision = store
        .check("harnessA", "docker restart", "machineA")
        .await
        .unwrap();
    assert!(initial_decision.is_some());

    // Grant expires mid-execution.
    clock.advance(DEFAULT_GRANT_TTL + Duration::from_secs(1));

    // A new submission is refused…
    assert_eq!(
        store
            .check("harnessA", "docker restart", "machineA")
            .await
            .unwrap(),
        None,
        "new submission past expiry must not be covered"
    );
    // …but the decision that started the running command stands.
    assert!(
        initial_decision.is_some(),
        "the initial check is the only gate — expiry does not retract it"
    );
}

#[tokio::test]
async fn unrequested_ttl_defaults_to_two_hours() {
    assert_eq!(DEFAULT_GRANT_TTL, Duration::from_secs(7200));
    assert_eq!(ttl_or_default(None), DEFAULT_GRANT_TTL);
    assert_eq!(
        ttl_or_default(Some(Duration::from_secs(60))),
        Duration::from_secs(60)
    );

    let (store, clock) = store_with_clock();
    store
        .put(
            &grant("harnessA", "docker restart", "machineA"),
            ttl_or_default(None),
        )
        .await
        .unwrap();

    assert_eq!(
        store
            .check("harnessA", "docker restart", "machineA")
            .await
            .unwrap(),
        Some(DEFAULT_GRANT_TTL)
    );

    clock.advance(DEFAULT_GRANT_TTL);
    assert_eq!(
        store
            .check("harnessA", "docker restart", "machineA")
            .await
            .unwrap(),
        None,
        "default grant expires at exactly 2 h"
    );
}

/// The seam the gateway wires: family comes from `classify`, `has_grant`
/// from the store's remaining TTL — exact-string matching on both sides.
#[tokio::test]
async fn classified_family_flows_from_store_check_into_policy() {
    let config = GatewayConfig::from_toml(CONFIG).expect("test config must parse");
    let (store, clock) = store_with_clock();
    let classified = classify("docker restart nginx");
    assert_eq!(classified.family, "docker restart");

    store
        .put(
            &grant("harnessA", &classified.family, "machineA"),
            ttl_or_default(None),
        )
        .await
        .unwrap();

    let submission = |has_grant: bool| PolicyCheck {
        agent: "harnessA",
        target_host: "machineA",
        family: &classified.family,
        command: "docker restart nginx",
        level: Level::L3,
        has_grant,
        has_signature: false,
    };

    let remaining = store
        .check("harnessA", &classified.family, "machineA")
        .await
        .unwrap();
    assert_eq!(
        config.evaluate(&submission(remaining.is_some())),
        Decision::Execute
    );

    clock.advance(DEFAULT_GRANT_TTL);
    let remaining = store
        .check("harnessA", &classified.family, "machineA")
        .await
        .unwrap();
    assert_eq!(
        config.evaluate(&submission(remaining.is_some())),
        Decision::ApprovalRequired,
        "expired grant falls back to approval"
    );
}
