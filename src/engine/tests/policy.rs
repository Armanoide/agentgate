//! Acceptance checks for the authorization policy, driven from outside the
//! crate through the public API (`GatewayConfig::from_toml` + `evaluate`)
//! exactly as the gateway will call them. Pure, table-driven, deterministic —
//! no services, no clock.

use engine::config::GatewayConfig;
use engine::model::Level;
use engine::policy::{Decision, PolicyCheck, Refusal};

const ADDRESSES: &str = r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
# These acceptance cases prove family enforcement — off by default in the engine.
enforce_allowed_families = true
"#;

/// Families the user blacklists: refused even granted and signed.
const BLACKLISTED: &[&str] = &["shutdown", "reboot", "kill"];

/// Ordinary L3 families: approval flow, no hard gate.
const WRITABLE: &[(&str, &str)] = &[
    ("docker restart", "docker restart nginx"),
    ("docker stop", "docker stop nginx"),
    ("systemctl restart", "systemctl restart nginx"),
];

/// Families below L3, to prove neither gate blocks them wrongly.
const READABLE: &[(&str, Level)] = &[("df", Level::L1), ("cat .env", Level::L2)];

fn agent(name: &str, hosts: &[&str], families: &[&str]) -> String {
    format!(
        r#"[[agents]]
name = "{name}"
public_key = "ssh-ed25519 AAAA_TEST {name}"
allowed_hosts = {hosts:?}
allowed_families = {families:?}
"#
    )
}

fn config(blacklist: &[&str], agents: &str) -> GatewayConfig {
    let text = format!("{ADDRESSES}blacklist = {blacklist:?}\n{agents}");
    GatewayConfig::from_toml(&text).expect("test config must parse")
}

fn check<'a>(
    agent: &'a str,
    host: &'a str,
    family: &'a str,
    command: &'a str,
    level: Level,
) -> PolicyCheck<'a> {
    PolicyCheck {
        agent,
        target_host: host,
        family,
        command,
        level,
        has_grant: false,
        has_signature: false,
    }
}

fn granted<'a>(c: PolicyCheck<'a>) -> PolicyCheck<'a> {
    PolicyCheck {
        has_grant: true,
        ..c
    }
}

fn signed<'a>(c: PolicyCheck<'a>) -> PolicyCheck<'a> {
    PolicyCheck {
        has_signature: true,
        ..c
    }
}

/// A forbidden pattern is absolute: a config that authorizes the agent for the
/// family, with grant + signature presented, still refuses. Control: what is
/// not forbidden does execute, so the refusal is not a broken-config artifact.
#[test]
fn forbidden_pattern_refused_even_authorized_granted_and_signed() {
    let cfg = config(
        &[],
        &agent("harnessA", &["machineA"], &["rm", "docker restart"]),
    );
    let refused = signed(granted(check(
        "harnessA",
        "machineA",
        "rm",
        "rm -rf /",
        Level::L3,
    )));
    assert_eq!(
        cfg.evaluate(&refused),
        Decision::Refused(Refusal::Forbidden)
    );
    assert_eq!(
        cfg.evaluate(&granted(check(
            "harnessA",
            "machineA",
            "docker restart",
            "docker restart nginx",
            Level::L3,
        ))),
        Decision::Execute,
        "the same config must still work for a clean family"
    );
}

/// The user blacklist refuses at any level, even granted and signed.
#[test]
fn blacklisted_family_refused_even_granted_and_signed() {
    let all: Vec<&str> = BLACKLISTED
        .iter()
        .copied()
        .chain(WRITABLE.iter().map(|(f, _)| *f))
        .chain(READABLE.iter().map(|(f, _)| *f))
        .collect();
    let cfg = config(BLACKLISTED, &agent("harnessA", &["machineA"], &all));
    for family in BLACKLISTED {
        let command = format!("{family} now");
        let refused = signed(granted(check(
            "harnessA",
            "machineA",
            family,
            &command,
            Level::L3,
        )));
        assert_eq!(
            cfg.evaluate(&refused),
            Decision::Refused(Refusal::Forbidden),
            "blacklisted family {family}"
        );
    }
    let clean = signed(granted(check(
        "harnessA",
        "machineA",
        "docker restart",
        "docker restart nginx",
        Level::L3,
    )));
    assert_eq!(cfg.evaluate(&clean), Decision::Execute);
}

/// The matrix is checked before any approval request: an unauthorized
/// (agent, host, family) is a definitive `exit 6`, never a `7`.
#[test]
fn matrix_refuses_before_any_approval_request() {
    let cfg = config(
        &[],
        &format!(
            "{}{}",
            agent("harnessA", &["machineA"], &["docker restart"]),
            agent("harnessB", &["machineB"], &["df"])
        ),
    );
    let cases: Vec<(&str, PolicyCheck, Decision)> = vec![
        (
            "agent absent from the matrix, no grant → refused not pending",
            check(
                "harnessB",
                "machineA",
                "docker restart",
                "docker restart x",
                Level::L3,
            ),
            Decision::Refused(Refusal::NotAuthorized),
        ),
        (
            "host outside the matrix, grant + signature presented",
            signed(granted(check(
                "harnessA",
                "machineB",
                "docker restart",
                "docker restart x",
                Level::L3,
            ))),
            Decision::Refused(Refusal::NotAuthorized),
        ),
        (
            "family outside the matrix but clean",
            granted(check(
                "harnessA",
                "machineA",
                "docker stop",
                "docker stop x",
                Level::L3,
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
            "L1 read",
            check("harnessA", "machineA", "df", "df", Level::L1),
        ),
        (
            "L2 read with grant",
            granted(check(
                "harnessA",
                "machineA",
                "cat .env",
                "cat .env",
                Level::L2,
            )),
        ),
        (
            "L3 write with grant + signature",
            signed(granted(check(
                "harnessA",
                "machineA",
                "docker restart",
                "docker restart nginx",
                Level::L3,
            ))),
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
    let cfg = config(&[], &agent("harnessA", &[], &[]));
    for (family, command, level) in [
        ("df", "df", Level::L1),
        ("cat .env", "cat .env", Level::L2),
        ("docker restart", "docker restart nginx", Level::L3),
    ] {
        let granted = signed(granted(check(
            "harnessA", "machineA", family, command, level,
        )));
        assert_eq!(
            cfg.evaluate(&granted),
            Decision::Refused(Refusal::NotAuthorized),
            "{level:?} must be refused by an empty authorization entry"
        );
    }
}

/// A clean L3 executes when granted and asks for approval (`exit 7`) when not.
#[test]
fn clean_l3_executes_with_grant_or_asks_approval_without() {
    let families: Vec<&str> = WRITABLE.iter().map(|(f, _)| *f).collect();
    let cfg = config(&[], &agent("harnessA", &["machineA"], &families));
    for (family, command) in WRITABLE {
        assert_eq!(
            cfg.evaluate(&granted(check(
                "harnessA",
                "machineA",
                family,
                command,
                Level::L3,
            ))),
            Decision::Execute,
            "{family} with a grant"
        );
        assert_eq!(
            cfg.evaluate(&check("harnessA", "machineA", family, command, Level::L3)),
            Decision::ApprovalRequired,
            "{family} without a grant"
        );
    }
}

/// L1 stays auto, L2 asks for approval — neither is gated by the blacklist
/// unless its own family is blacklisted.
#[test]
fn l1_auto_and_l2_approval_below_the_gates() {
    let families: Vec<&str> = READABLE.iter().map(|(f, _)| *f).collect();
    let cfg = config(&[], &agent("harnessA", &["machineA"], &families));
    assert_eq!(
        cfg.evaluate(&check("harnessA", "machineA", "df", "df", Level::L1)),
        Decision::Execute,
        "the blacklist must not gate an unlisted L1"
    );
    assert_eq!(
        cfg.evaluate(&check(
            "harnessA",
            "machineA",
            "cat .env",
            "cat .env",
            Level::L2
        )),
        Decision::ApprovalRequired,
        "L2 without a grant asks"
    );
    assert_eq!(
        cfg.evaluate(&granted(check(
            "harnessA",
            "machineA",
            "cat .env",
            "cat .env",
            Level::L2,
        ))),
        Decision::Execute,
        "L2 with a grant executes"
    );
}

/// The blacklist matches the family exactly: no prefix matching in either
/// direction.
#[test]
fn blacklist_matching_is_exact_not_prefixed() {
    let cfg = config(
        &["docker restart"],
        &agent(
            "harnessA",
            &["machineA"],
            &["docker restart", "docker stop"],
        ),
    );
    assert_eq!(
        cfg.evaluate(&granted(check(
            "harnessA",
            "machineA",
            "docker stop",
            "docker stop nginx",
            Level::L3,
        ))),
        Decision::Execute,
        "a family near the entry is not blacklisted"
    );
}

/// A signature proves nothing to the policy: presenting one, forged or
/// simulated, changes no outcome — for every kind of decision.
#[test]
fn simulated_signature_never_changes_the_outcome() {
    let cfg = config(
        &["shutdown"],
        &format!(
            "{}{}",
            agent(
                "harnessA",
                &["machineA"],
                &["docker restart", "rm", "shutdown", "cat .env"]
            ),
            agent("harnessB", &["machineB"], &["df"])
        ),
    );
    let cases: Vec<(&str, PolicyCheck, Decision)> = vec![
        (
            "execute",
            granted(check(
                "harnessA",
                "machineA",
                "docker restart",
                "docker restart nginx",
                Level::L3,
            )),
            Decision::Execute,
        ),
        (
            "approval required",
            check(
                "harnessA",
                "machineA",
                "docker restart",
                "docker restart nginx",
                Level::L3,
            ),
            Decision::ApprovalRequired,
        ),
        (
            "blacklisted",
            granted(check(
                "harnessA",
                "machineA",
                "shutdown",
                "shutdown now",
                Level::L3,
            )),
            Decision::Refused(Refusal::Forbidden),
        ),
        (
            "not authorized",
            check(
                "harnessB",
                "machineA",
                "docker restart",
                "docker restart x",
                Level::L3,
            ),
            Decision::Refused(Refusal::NotAuthorized),
        ),
        (
            "forbidden pattern",
            granted(check("harnessA", "machineA", "rm", "rm -rf /", Level::L3)),
            Decision::Refused(Refusal::Forbidden),
        ),
    ];
    for (name, unsigned, expected) in cases {
        assert_eq!(cfg.evaluate(&unsigned), expected, "case: {name}");
        assert_eq!(
            cfg.evaluate(&signed(unsigned)),
            expected,
            "case {name}: a signature must not change the outcome"
        );
    }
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

/// The hard gates are absolute at any level: a blacklisted family or a
/// forbidden-pattern command is refused even when classified L1 — the policy
/// makes no level exception, and neither does `evaluate`.
#[test]
fn hard_gates_refuse_at_any_level_including_l1() {
    let cfg = config(
        &["shutdown"],
        &agent("harnessA", &["machineA"], &["shutdown", "df"]),
    );
    let cases: Vec<(&str, PolicyCheck, Decision)> = vec![
        (
            "blacklisted family classified L1",
            check(
                "harnessA",
                "machineA",
                "shutdown",
                "shutdown now",
                Level::L1,
            ),
            Decision::Refused(Refusal::Forbidden),
        ),
        (
            "blacklisted family L1 with grant + signature",
            signed(granted(check(
                "harnessA",
                "machineA",
                "shutdown",
                "shutdown now",
                Level::L1,
            ))),
            Decision::Refused(Refusal::Forbidden),
        ),
        (
            "forbidden pattern classified L1",
            check("harnessA", "machineA", "df", "rm -rf /", Level::L1),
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
                "harnessA",
                "machineA",
                "shutdown",
                "shutdown now",
                Level::L3,
            ),
            Decision::Refused(Refusal::Forbidden),
        ),
        (
            "forbidden pattern, unknown agent → Forbidden not NotAuthorized",
            check("ghost", "machineZ", "docker restart", "rm -rf /", Level::L3),
            Decision::Refused(Refusal::Forbidden),
        ),
        (
            "control: matrix violation alone → NotAuthorized",
            check(
                "harnessA",
                "machineA",
                "docker restart",
                "docker restart x",
                Level::L3,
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
            agent("harnessA", &["machineA"], &["shutdown"])
        )
    };
    let open = GatewayConfig::from_toml(&text(&[])).expect("open config must parse");
    assert_eq!(
        open.evaluate(&check(
            "harnessA",
            "machineA",
            "shutdown",
            "shutdown now",
            Level::L3
        )),
        Decision::ApprovalRequired,
        "an empty blacklist must not refuse anything"
    );
    assert_eq!(
        open.evaluate(&signed(granted(check(
            "harnessA",
            "machineA",
            "shutdown",
            "shutdown now",
            Level::L3,
        )))),
        Decision::Execute
    );
    let closed = GatewayConfig::from_toml(&text(&["shutdown"])).expect("closed config parses");
    assert_eq!(
        closed.evaluate(&signed(granted(check(
            "harnessA",
            "machineA",
            "shutdown",
            "shutdown now",
            Level::L3,
        )))),
        Decision::Refused(Refusal::Forbidden),
        "the same binary with one more blacklist line refuses"
    );
}
