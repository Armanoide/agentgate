//! Policy acceptance checks, driven from outside the crate through the public
//! API as the gateway calls it. No services, no clock.

mod harness;
use domain::config::GatewayConfig;
use domain::model::Level;
use domain::policy::{Decision, PolicyCheck, Refusal};
use harness::policy::{agent, check, config, granted, ADDRESSES, BLACKLISTED, READABLE, WRITABLE};

/// A forbidden pattern is absolute: a config that authorizes the agent for the
/// family, with grant presented, still refuses. Control: what is not forbidden
/// does execute, so the refusal is not a broken-config artifact.
#[test]
fn forbidden_pattern_refused_even_authorized_granted() {
    let cfg = config(&[], &agent("agent1", &["host1"], &["rm", "docker restart"]));
    let refused = granted(check("agent1", "host1", "rm", "rm -rf /", Level::LDanger));
    assert_eq!(
        cfg.evaluate(&refused),
        Decision::Refused(Refusal::Forbidden)
    );
    assert_eq!(
        cfg.evaluate(&granted(check(
            "agent1",
            "host1",
            "docker restart",
            "docker restart nginx",
            Level::LDanger,
        ))),
        Decision::Execute,
        "the same config must still work for a clean family"
    );
}

/// The user blacklist refuses at any level, even when granted.
#[test]
fn blacklisted_family_refused_even_granted() {
    let all: Vec<&str> = BLACKLISTED
        .iter()
        .copied()
        .chain(WRITABLE.iter().map(|(f, _)| *f))
        .chain(READABLE.iter().map(|(f, _)| *f))
        .collect();
    let cfg = config(BLACKLISTED, &agent("agent1", &["host1"], &all));
    for family in BLACKLISTED {
        let command = format!("{family} now");
        let refused = granted(check("agent1", "host1", family, &command, Level::LDanger));
        assert_eq!(
            cfg.evaluate(&refused),
            Decision::Refused(Refusal::Forbidden),
            "blacklisted family {family}"
        );
    }
    let clean = granted(check(
        "agent1",
        "host1",
        "docker restart",
        "docker restart nginx",
        Level::LDanger,
    ));
    assert_eq!(cfg.evaluate(&clean), Decision::Execute);
}

/// The blacklist matches the family exactly: no prefix matching in either
/// direction.
#[test]
fn blacklist_matching_is_exact_not_prefixed() {
    let cfg = config(
        &["docker restart"],
        &agent("agent1", &["host1"], &["docker restart", "docker stop"]),
    );
    assert_eq!(
        cfg.evaluate(&granted(check(
            "agent1",
            "host1",
            "docker stop",
            "docker stop nginx",
            Level::LDanger,
        ))),
        Decision::Execute,
        "a family near the entry is not blacklisted"
    );
}

/// The hard gates are absolute at any level: a blacklisted family or a
/// forbidden-pattern command is refused even when classified LSafe — the policy
/// makes no level exception, and neither does `evaluate`.
#[test]
fn hard_gates_refuse_at_any_level_including_lsafe() {
    let cfg = config(
        &["shutdown"],
        &agent("agent1", &["host1"], &["shutdown", "df"]),
    );
    let cases: Vec<(&str, PolicyCheck, Decision)> = vec![
        (
            "blacklisted family classified LSafe",
            check("agent1", "host1", "shutdown", "shutdown now", Level::LSafe),
            Decision::Refused(Refusal::Forbidden),
        ),
        (
            "blacklisted family LSafe with grant",
            granted(check(
                "agent1",
                "host1",
                "shutdown",
                "shutdown now",
                Level::LSafe,
            )),
            Decision::Refused(Refusal::Forbidden),
        ),
        (
            "forbidden pattern classified LSafe",
            check("agent1", "host1", "df", "rm -rf /", Level::LSafe),
            Decision::Refused(Refusal::Forbidden),
        ),
    ];
    for (name, c, expected) in cases {
        assert_eq!(cfg.evaluate(&c), expected, "case: {name}");
    }
}

/// Refusal order is forbidden → blacklist → matrix: a command caught by an
/// upstream gate reports the strongest refusal, never `NotAuthorized` and
/// never an approval request. A matrix-only violation still reports
/// `NotAuthorized`, so the order is observable, not a constant.
#[test]
fn gates_are_ordered_forbidden_then_blacklist_then_matrix() {
    let cfg = config(&["shutdown"], "");
    let cases: Vec<(&str, PolicyCheck, Decision)> = vec![
        (
            "blacklisted family, empty matrix → Forbidden not NotAuthorized",
            check(
                "agent1",
                "host1",
                "shutdown",
                "shutdown now",
                Level::LDanger,
            ),
            Decision::Refused(Refusal::Forbidden),
        ),
        (
            "forbidden pattern, unknown agent → Forbidden not NotAuthorized",
            check(
                "ghost",
                "hostZ",
                "docker restart",
                "rm -rf /",
                Level::LDanger,
            ),
            Decision::Refused(Refusal::Forbidden),
        ),
        (
            "control: matrix violation alone → NotAuthorized",
            check(
                "agent1",
                "host1",
                "docker restart",
                "docker restart x",
                Level::LDanger,
            ),
            Decision::Refused(Refusal::NotAuthorized),
        ),
    ];
    for (name, c, expected) in cases {
        let decision = cfg.evaluate(&c);
        assert_eq!(decision, expected, "case: {name}");
        assert_ne!(decision.exit_code().code(), 7, "case: {name}");
    }
}

/// The blacklist is runtime config, not code: with an empty blacklist the same
/// families flow normally (approval or execution); adding them to the
/// versioned text at runtime closes the gate — zero recompilation.
#[test]
fn blacklist_is_runtime_config_not_code() {
    let text = |blacklist: &[&str]| -> String {
        format!(
            "{ADDRESSES}blacklist = {blacklist:?}\n{}",
            agent("agent1", &["host1"], &["shutdown"])
        )
    };
    let open = GatewayConfig::from_toml(&text(&[])).expect("open config must parse");
    assert_eq!(
        open.evaluate(&check(
            "agent1",
            "host1",
            "shutdown",
            "shutdown now",
            Level::LDanger
        )),
        Decision::ApprovalRequired,
        "an empty blacklist must not refuse anything"
    );
    assert_eq!(
        open.evaluate(&granted(check(
            "agent1",
            "host1",
            "shutdown",
            "shutdown now",
            Level::LDanger,
        ))),
        Decision::Execute
    );
    let closed = GatewayConfig::from_toml(&text(&["shutdown"])).expect("closed config parses");
    assert_eq!(
        closed.evaluate(&granted(check(
            "agent1",
            "host1",
            "shutdown",
            "shutdown now",
            Level::LDanger,
        ))),
        Decision::Refused(Refusal::Forbidden),
        "the same binary with one more blacklist line refuses"
    );
}
