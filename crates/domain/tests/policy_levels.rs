//! Policy acceptance checks, driven from outside the crate through the public
//! API as the gateway calls it. No services, no clock.

mod harness;
use domain::model::Level;
use domain::policy::{Decision, Refusal};
use harness::policy::{agent, check, config, granted, READABLE, WRITABLE};

/// A clean LDanger executes when granted and asks for approval (`exit 7`) when not.
#[test]
fn clean_ldanger_executes_with_grant_or_asks_approval_without() {
    let families: Vec<&str> = WRITABLE.iter().map(|(f, _)| *f).collect();
    let cfg = config(&[], &agent("agent1", &["host1"], &families));
    for (family, command) in WRITABLE {
        assert_eq!(
            cfg.evaluate(&granted(check(
                "agent1",
                "host1",
                family,
                command,
                Level::LDanger,
            ))),
            Decision::Execute,
            "{family} with a grant"
        );
        assert_eq!(
            cfg.evaluate(&check("agent1", "host1", family, command, Level::LDanger)),
            Decision::ApprovalRequired,
            "{family} without a grant"
        );
    }
}

/// LSafe stays auto, LReview asks for approval — neither is gated by the blacklist
/// unless its own family is blacklisted.
#[test]
fn lsafe_auto_and_lreview_approval_below_the_gates() {
    let families: Vec<&str> = READABLE.iter().map(|(f, _)| *f).collect();
    let cfg = config(&[], &agent("agent1", &["host1"], &families));
    assert_eq!(
        cfg.evaluate(&check("agent1", "host1", "df", "df", Level::LSafe)),
        Decision::Execute,
        "the blacklist must not gate an unlisted LSafe"
    );
    assert_eq!(
        cfg.evaluate(&check(
            "agent1",
            "host1",
            "cat .env",
            "cat .env",
            Level::LReview
        )),
        Decision::ApprovalRequired,
        "LReview without a grant asks"
    );
    assert_eq!(
        cfg.evaluate(&granted(check(
            "agent1",
            "host1",
            "cat .env",
            "cat .env",
            Level::LReview,
        ))),
        Decision::Execute,
        "LReview with a grant executes"
    );
}

/// Every refusal reason is a definitive `exit 6`; only a missing grant is `7`.
#[test]
fn decisions_carry_their_semantic_exit_codes() {
    assert_eq!(Decision::Execute.exit_code().code(), 0);
    assert_eq!(Decision::ApprovalRequired.exit_code().code(), 7);
    for reason in [Refusal::NotAuthorized, Refusal::Forbidden] {
        assert_eq!(
            Decision::Refused(reason.clone()).exit_code().code(),
            6,
            "refusal {reason:?} must be exit 6"
        );
    }
}
