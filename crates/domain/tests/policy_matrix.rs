//! Policy acceptance checks, driven from outside the crate through the public
//! API as the gateway calls it. No services, no clock.

mod harness;
use domain::model::Level;
use domain::policy::{Decision, PolicyCheck, Refusal};
use harness::policy::{agent, check, config, granted};

/// The matrix is checked before any approval request: an unauthorized
/// (agent, host, family) is a definitive `exit 6`, never a `7`.
#[test]
fn matrix_refuses_before_any_approval_request() {
    let cfg = config(
        &[],
        &format!(
            "{}{}",
            agent("agent1", &["host1"], &["docker restart"]),
            agent("agent2", &["host2"], &["df"])
        ),
    );
    let cases: Vec<(&str, PolicyCheck, Decision)> = vec![
        (
            "agent absent from the matrix, no grant → refused not pending",
            check(
                "agent2",
                "host1",
                "docker restart",
                "docker restart x",
                Level::LDanger,
            ),
            Decision::Refused(Refusal::NotAuthorized),
        ),
        (
            "host outside the matrix, grant presented",
            granted(check(
                "agent1",
                "host2",
                "docker restart",
                "docker restart x",
                Level::LDanger,
            )),
            Decision::Refused(Refusal::NotAuthorized),
        ),
        (
            "family outside the matrix but clean",
            granted(check(
                "agent1",
                "host1",
                "docker stop",
                "docker stop x",
                Level::LDanger,
            )),
            Decision::Refused(Refusal::NotAuthorized),
        ),
    ];
    for (name, c, expected) in cases {
        let decision = cfg.evaluate(&c);
        assert_eq!(decision, expected, "case: {name}");
        assert_ne!(
            decision.exit_code().code(),
            7,
            "case: {name} must not surface as approval-required"
        );
    }
}

/// No agent registered ⇒ nothing is authorized, at any level (fail-closed).
#[test]
fn empty_matrix_refuses_everything() {
    let cfg = config(&[], "");
    let cases: Vec<(&str, PolicyCheck)> = vec![
        (
            "LSafe read",
            check("agent1", "host1", "df", "df", Level::LSafe),
        ),
        (
            "LReview read with grant",
            granted(check(
                "agent1",
                "host1",
                "cat .env",
                "cat .env",
                Level::LReview,
            )),
        ),
        (
            "LDanger write with grant",
            granted(check(
                "agent1",
                "host1",
                "docker restart",
                "docker restart nginx",
                Level::LDanger,
            )),
        ),
    ];
    for (name, c) in cases {
        assert_eq!(
            cfg.evaluate(&c),
            Decision::Refused(Refusal::NotAuthorized),
            "case: {name}"
        );
    }
}

/// An agent registered with no hosts and no families has no rights at all.
#[test]
fn agent_without_hosts_or_families_refuses_everything() {
    let cfg = config(&[], &agent("agent1", &[], &[]));
    for (family, command, level) in [
        ("df", "df", Level::LSafe),
        ("cat .env", "cat .env", Level::LReview),
        ("docker restart", "docker restart nginx", Level::LDanger),
    ] {
        let granted = granted(check("agent1", "host1", family, command, level));
        assert_eq!(
            cfg.evaluate(&granted),
            Decision::Refused(Refusal::NotAuthorized),
            "{level:?} must be refused by an empty authorization entry"
        );
    }
}
