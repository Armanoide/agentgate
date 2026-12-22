//! Acceptance checks for the authorization policy, driven from outside the
//! crate through the public API (`GatewayConfig::from_toml` + `evaluate`)
//! exactly as the gateway will call them. Pure, table-driven, deterministic —
//! no services, no clock.

use domain::config::GatewayConfig;
use domain::model::Level;
use domain::policy::PolicyCheck;

pub(crate) const ADDRESSES: &str = r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
# These acceptance cases prove family enforcement — off by default in the engine.
enforce_allowed_families = true
"#;

/// Families the user blacklists: refused even when granted.
pub(crate) const BLACKLISTED: &[&str] = &["shutdown", "reboot", "kill"];

/// Ordinary LDanger families: approval flow, no hard gate.
pub(crate) const WRITABLE: &[(&str, &str)] = &[
    ("docker restart", "docker restart nginx"),
    ("docker stop", "docker stop nginx"),
    ("systemctl restart", "systemctl restart nginx"),
];

/// Families below LDanger, to prove neither gate blocks them wrongly.
pub(crate) const READABLE: &[(&str, Level)] = &[("df", Level::LSafe), ("cat .env", Level::LReview)];

pub(crate) fn agent(name: &str, hosts: &[&str], families: &[&str]) -> String {
    format!(
        r#"[[agents]]
name = "{name}"
public_key = "ssh-ed25519 AAAA_TEST {name}"
allowed_hosts = {hosts:?}
allowed_families = {families:?}
"#
    )
}

pub(crate) fn config(blacklist: &[&str], agents: &str) -> GatewayConfig {
    let text = format!("{ADDRESSES}blacklist = {blacklist:?}\n{agents}");
    GatewayConfig::from_toml(&text).expect("test config must parse")
}

pub(crate) fn check<'a>(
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
    }
}

pub(crate) fn granted<'a>(c: PolicyCheck<'a>) -> PolicyCheck<'a> {
    PolicyCheck {
        has_grant: true,
        ..c
    }
}
