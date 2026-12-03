//! Authorization policy evaluation (pure). Evaluation order: forbidden
//! patterns → user blacklist → matrix → grant. Anything clean at LSafe executes;
//! anything else asks for approval — refusals are definitive, before any request.

use crate::config::GatewayConfig;
use crate::forbidden::check_forbidden;
use crate::model::{ExitCode, Level};

/// Everything the gateway knows when a command is submitted.
#[derive(Debug, Clone)]
pub struct PolicyCheck<'a> {
    pub agent: &'a str,
    pub target_host: &'a str,
    /// Normalized family (verb + subcommand, e.g. `docker restart`).
    pub family: &'a str,
    /// Raw command text — forbidden patterns match on it, not on the family.
    pub command: &'a str,
    pub level: Level,
    /// A valid grant exists for (agent, family, host).
    pub has_grant: bool,
    /// A signature was presented. It proves nothing here and unlocks nothing —
    /// a forged or simulated signature must never change an outcome.
    pub has_signature: bool,
}

/// Reason for a definitive refusal (`exit 6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The matrix does not allow this agent on (host, family).
    NotAuthorized,
    /// Forbidden pattern or blacklisted family — never executed, even approved.
    Forbidden,
}

/// Typed outcome of a policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Authorized, clean, grant present (or LSafe) — execute now.
    Execute,
    /// Authorized and clean but no grant — create an approval request.
    ApprovalRequired,
    /// Definitive refusal with reason, before any approval request.
    Refused(Refusal),
}

impl Decision {
    /// The semantic exit code carried back to the agent.
    pub fn exit_code(&self) -> ExitCode {
        match self {
            Decision::Execute => ExitCode::Ok,
            Decision::ApprovalRequired => ExitCode::ApprovalRequired,
            Decision::Refused(_) => ExitCode::Refused,
        }
    }
}

impl GatewayConfig {
    /// Evaluate a submitted command: forbidden patterns, blacklist, matrix, grant.
    pub fn evaluate(&self, check: &PolicyCheck) -> Decision {
        if check_forbidden(check.command).is_some() {
            return Decision::Refused(Refusal::Forbidden);
        }
        if self.blacklisted(check.family) {
            return Decision::Refused(Refusal::Forbidden);
        }
        if !self.agent_allows(check.agent, check.target_host, check.family) {
            return Decision::Refused(Refusal::NotAuthorized);
        }
        if check.level == Level::LSafe || check.has_grant {
            return Decision::Execute;
        }
        Decision::ApprovalRequired
    }

    fn blacklisted(&self, family: &str) -> bool {
        self.blacklist.iter().any(|entry| entry == family)
    }

    fn agent_allows(&self, agent: &str, host: &str, family: &str) -> bool {
        self.agents.iter().any(|entry| {
            entry.name == agent
                && entry
                    .allowed_hosts
                    .iter()
                    .any(|allowed_host| allowed_host == host)
                && (!self.enforce_allowed_families
                    || entry
                        .allowed_families
                        .iter()
                        .any(|allowed_family| allowed_family == family))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = r#"
listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
blacklist = ["shutdown", "reboot", "kill"]

[[agents]]
name = "agent1"
public_key = "ssh-ed25519 AAAA_TEST agent1"
allowed_hosts = ["host1", "host2"]
allowed_families = ["docker restart", "systemctl restart", "df", "cat .env"]

[[agents]]
name = "agent2"
public_key = "ssh-ed25519 AAAA_TEST agent2"
allowed_hosts = ["host2"]
allowed_families = ["docker restart", "df"]
"#;

    fn config() -> GatewayConfig {
        GatewayConfig::from_toml(CONFIG).expect("test config must parse")
    }

    /// Same matrix with family enforcement turned on. The flag must land in the
    /// root table — appending it after CONFIG would nest it under `[[agents]]`.
    fn strict_config() -> GatewayConfig {
        let text = CONFIG.replacen(
            "[[agents]]",
            "enforce_allowed_families = true\n[[agents]]",
            1,
        );
        GatewayConfig::from_toml(&text).expect("strict test config must parse")
    }

    fn check(
        agent: &'static str,
        host: &'static str,
        family: &'static str,
        command: &'static str,
        level: Level,
    ) -> PolicyCheck<'static> {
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

    #[test]
    fn evaluates_patterns_blacklist_matrix_and_grant() {
        let cfg = config();
        let cases: Vec<(&str, PolicyCheck, Decision)> = vec![
            (
                "forbidden pattern refused even with grant + signature",
                PolicyCheck {
                    has_grant: true,
                    has_signature: true,
                    ..check("agent1", "host1", "rm", "rm -rf /", Level::LDanger)
                },
                Decision::Refused(Refusal::Forbidden),
            ),
            (
                "blacklisted family refused even with grant + signature",
                PolicyCheck {
                    has_grant: true,
                    has_signature: true,
                    ..check(
                        "agent1",
                        "host1",
                        "shutdown",
                        "shutdown now",
                        Level::LDanger,
                    )
                },
                Decision::Refused(Refusal::Forbidden),
            ),
            (
                "clean LDanger with grant + signature accepted",
                PolicyCheck {
                    has_grant: true,
                    has_signature: true,
                    ..check(
                        "agent1",
                        "host1",
                        "docker restart",
                        "docker restart nginx",
                        Level::LDanger,
                    )
                },
                Decision::Execute,
            ),
            (
                "clean LDanger without grant → approval first",
                check(
                    "agent1",
                    "host1",
                    "docker restart",
                    "docker restart nginx",
                    Level::LDanger,
                ),
                Decision::ApprovalRequired,
            ),
            (
                "agent not authorized on host → refused before any approval",
                PolicyCheck {
                    has_grant: true,
                    ..check(
                        "agent2",
                        "host1",
                        "docker restart",
                        "docker restart x",
                        Level::LDanger,
                    )
                },
                Decision::Refused(Refusal::NotAuthorized),
            ),
            (
                "unknown agent → refused",
                check("ghost", "host1", "df", "df", Level::LSafe),
                Decision::Refused(Refusal::NotAuthorized),
            ),
            (
                "LSafe authorized → auto-execute",
                check("agent1", "host2", "df", "df -h", Level::LSafe),
                Decision::Execute,
            ),
            (
                "LReview without grant → approval",
                check("agent1", "host1", "cat .env", "cat .env", Level::LReview),
                Decision::ApprovalRequired,
            ),
        ];
        for (name, c, expected) in cases {
            assert_eq!(cfg.evaluate(&c), expected, "case: {name}");
        }
    }

    #[test]
    fn blacklist_is_exact_match_on_family() {
        let cfg = strict_config();
        assert_eq!(
            cfg.evaluate(&check(
                "agent1",
                "host1",
                "shutdown now",
                "shutdown now",
                Level::LDanger
            )),
            Decision::Refused(Refusal::NotAuthorized),
            "a family longer than the entry is not blacklisted"
        );
    }

    #[test]
    fn any_family_passes_for_an_authorized_host_by_default() {
        let cfg = config();
        assert!(!cfg.enforce_allowed_families, "flag defaults to false");
        assert_eq!(
            cfg.evaluate(&check("agent1", "host1", "pwd", "pwd", Level::LSafe)),
            Decision::Execute,
            "\"pwd\" is not in allowed_families but the flag is off"
        );
        assert_eq!(
            cfg.evaluate(&check(
                "agent1",
                "host1",
                "shutdown now",
                "shutdown now",
                Level::LDanger
            )),
            Decision::ApprovalRequired,
            "family enforcement off still leaves the level gates in place"
        );
    }

    #[test]
    fn listed_families_only_when_the_flag_is_on() {
        let cfg = strict_config();
        assert_eq!(
            cfg.evaluate(&check("agent1", "host1", "pwd", "pwd", Level::LSafe)),
            Decision::Refused(Refusal::NotAuthorized)
        );
        assert_eq!(
            cfg.evaluate(&check("agent1", "host1", "df", "df -h", Level::LSafe)),
            Decision::Execute
        );
    }

    #[test]
    fn decisions_map_to_semantic_exit_codes() {
        assert_eq!(Decision::Execute.exit_code(), ExitCode::Ok);
        assert_eq!(
            Decision::ApprovalRequired.exit_code(),
            ExitCode::ApprovalRequired
        );
        assert_eq!(Decision::Refused(Refusal::Forbidden).exit_code().code(), 6);
    }
}
