//! Gateway configuration skeleton, loaded once from a versioned TOML file.
//! Parsing is pure (`from_toml`); reading the file is the caller's job —
//! core stays I/O-free.

use crate::error::CoreError;
use serde::Deserialize;
use std::path::PathBuf;

/// Full gateway configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    /// Agent-facing API listen address (TLS).
    pub listen: String,
    /// OpenBao (vault) address.
    pub bao_addr: String,
    /// Postgres 16 address (TCP).
    pub postgres_addr: String,
    /// Redis address (TCP).
    pub redis_addr: String,
    /// Unix socket of the signer.
    pub signer_socket: PathBuf,
    /// CredsProvider backend choice — one line of config.
    #[serde(default)]
    pub creds_provider: CredsProviderKind,
    /// Validity requested for throwaway SSH certs (10 min). Must stay ≤ the
    /// role's `max_ttl` — OpenBao refuses a longer TTL at sign time (400),
    /// so every signature would fail.
    #[serde(default = "default_ssh_cert_ttl_secs")]
    pub ssh_cert_ttl_secs: u64,
    /// Role on the OpenBao SSH CA sign endpoint (`/v1/ssh/sign/<role>`).
    #[serde(default = "default_bao_ssh_sign_role")]
    pub bao_ssh_sign_role: String,
    /// mTLS client cert of the `agentgate` identity (path, not secret).
    #[serde(default)]
    pub bao_client_cert: Option<PathBuf>,
    /// Private key of the `agentgate` client cert.
    #[serde(default)]
    pub bao_client_key: Option<PathBuf>,
    /// CA used to verify the OpenBao server certificate.
    #[serde(default)]
    pub bao_ca_cert: Option<PathBuf>,
    /// User blacklist at family level — refused directly, never approved.
    #[serde(default)]
    pub blacklist: Vec<String>,
    /// When false (default), any command family is allowed for a host in
    /// allowed_hosts. When true, only families listed in `allowed_families` pass.
    #[serde(default)]
    pub enforce_allowed_families: bool,
    /// Authorization matrix + registered public keys, one entry per agent.
    #[serde(default)]
    pub agents: Vec<AgentConfig>,
    /// Target hosts the gateway may SSH to, each pinned to one host key.
    #[serde(default)]
    pub hosts: Vec<HostConfig>,
    /// TLS certificate for the agent-facing API (path, not secret).
    #[serde(default)]
    pub tls_cert: Option<PathBuf>,
    /// TLS private key for the agent-facing API (path, not secret).
    #[serde(default)]
    pub tls_key: Option<PathBuf>,
    /// Interval between hash-chain verifications, in seconds. Default 3600
    /// seconds; 0 disables the job.
    #[serde(default)]
    pub jobs_interval_secs: Option<u64>,
    /// Path to a file that stores the last-seen tip hash per table ("commands",
    /// "decisions"). Lets the job detect tail deletion / full-chain rewrite.
    /// Absent → anchor disabled (current behavior: interior tampering only).
    #[serde(default)]
    pub chain_state_file: Option<PathBuf>,
    /// ntfy base URL (e.g. https://notif.example.net) — all four fields are
    /// required for alerts to fire; absent → the job logs, never sends.
    #[serde(default)]
    pub ntfy_url: Option<String>,
    /// ntfy topic the job publishes to.
    #[serde(default)]
    pub ntfy_topic: Option<String>,
    /// ntfy user to authenticate as.
    #[serde(default)]
    pub ntfy_user: Option<String>,
    /// File holding the ntfy password (path, not secret).
    #[serde(default)]
    pub ntfy_password_file: Option<PathBuf>,
}

/// CredsProvider backend selected by config. Only OpenBao is
/// implemented in the MVP; the others parse but refuse at construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredsProviderKind {
    #[default]
    #[serde(rename = "openbao")]
    OpenBao,
    Local,
    Bitwarden,
    Infisical,
}

fn default_ssh_cert_ttl_secs() -> u64 {
    600
}

fn default_bao_ssh_sign_role() -> String {
    "ai-agent-role".to_string()
}

/// One agent: its registered public key and what it may run where.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    pub name: String,
    /// Registered SSH public key (revocation = remove this entry).
    pub public_key: String,
    /// Hosts this agent may target.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// Families this agent may run.
    #[serde(default)]
    pub allowed_families: Vec<String>,
}

/// One target host and the pinned host key the gateway refuses everything else.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostConfig {
    pub host: String,
    /// Pinned host public key, OpenSSH format — compared at connect time.
    pub host_key: String,
}

impl GatewayConfig {
    /// Parse gateway config from TOML text. An empty authorization matrix is valid.
    pub fn from_toml(text: &str) -> Result<Self, CoreError> {
        let config: Self = toml::from_str(text).map_err(|e| CoreError::Config(e.to_string()))?;
        if let Some(topic) = config.ntfy_topic.as_deref() {
            let valid = !topic.is_empty()
                && topic
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
            if !valid {
                return Err(CoreError::Config(format!(
                    "ntfy_topic '{topic}' is not a valid topic (letters, digits, '-', '_', '.' only)"
                )));
            }
        }
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
"#;

    #[test]
    fn parses_valid_config_with_empty_matrix() {
        let cfg = GatewayConfig::from_toml(MINIMAL).expect("minimal config must parse");
        assert_eq!(cfg.listen, "127.0.0.1:8443");
        assert_eq!(cfg.redis_addr, "127.0.0.1:6379");
        assert!(cfg.blacklist.is_empty());
        assert!(
            cfg.agents.is_empty(),
            "empty authorization matrix is accepted"
        );
    }

    #[test]
    fn enforce_allowed_families_absent_defaults_to_false() {
        // MINIMAL carries no flag key — also proves deny_unknown_fields accepts it.
        let cfg = GatewayConfig::from_toml(MINIMAL).expect("minimal config must parse");
        assert!(!cfg.enforce_allowed_families, "flag defaults to false");
    }

    #[test]
    fn rejects_unknown_top_level_key() {
        let toml = format!("{MINIMAL}\nnot_a_real_key = 1\n");
        let err = GatewayConfig::from_toml(&toml).unwrap_err();
        assert!(matches!(err, CoreError::Config(_)), "{err}");
    }

    #[test]
    fn rejects_a_topic_with_path_characters() {
        let err = GatewayConfig::from_toml(
            "listen = \"127.0.0.1:8443\"\nbao_addr = \"https://127.0.0.1:8200\"\npostgres_addr = \"127.0.0.1:5432\"\nredis_addr = \"127.0.0.1:6379\"\nsigner_socket = \"/run/agentgate/signer.sock\"\nntfy_topic = \"agentgate/prod\"",
        )
        .unwrap_err();
        assert!(matches!(err, CoreError::Config(_)));
    }

    #[test]
    fn accepts_a_valid_topic() {
        let cfg = GatewayConfig::from_toml(
            "listen = \"127.0.0.1:8443\"\nbao_addr = \"https://127.0.0.1:8200\"\npostgres_addr = \"127.0.0.1:5432\"\nredis_addr = \"127.0.0.1:6379\"\nsigner_socket = \"/run/agentgate/signer.sock\"\nntfy_topic = \"agentgate-alerts\"",
        )
        .expect("valid topic must parse");
        assert_eq!(cfg.ntfy_topic.as_deref(), Some("agentgate-alerts"));
    }

    #[test]
    fn parses_full_config_with_matrix() {
        let toml = format!(
            r#"{MINIMAL}
blacklist = ["shutdown", "reboot", "kill"]

[[agents]]
name = "harnessA"
public_key = "ssh-ed25519 AAAA_TEST harnessA"
allowed_hosts = ["machineA", "machineB"]
allowed_families = ["docker restart"]
"#
        );
        let cfg = GatewayConfig::from_toml(&toml).expect("full config must parse");
        assert_eq!(cfg.blacklist, ["shutdown", "reboot", "kill"]);
        assert_eq!(cfg.agents.len(), 1);
        assert_eq!(cfg.agents[0].name, "harnessA");
        assert_eq!(cfg.agents[0].allowed_hosts, ["machineA", "machineB"]);
    }

    #[test]
    fn rejects_missing_required_address() {
        let err = GatewayConfig::from_toml("listen = \"x\"").unwrap_err();
        assert!(matches!(err, CoreError::Config(_)));
    }

    #[test]
    fn creds_provider_defaults_to_openbao_with_10min_ttl() {
        let cfg = GatewayConfig::from_toml(MINIMAL).expect("minimal config must parse");
        assert_eq!(cfg.creds_provider, CredsProviderKind::OpenBao);
        assert_eq!(cfg.ssh_cert_ttl_secs, 600);
        assert_eq!(cfg.bao_ssh_sign_role, "ai-agent-role");
    }

    #[test]
    fn creds_provider_choice_is_one_config_line() {
        for (value, kind) in [
            ("openbao", CredsProviderKind::OpenBao),
            ("local", CredsProviderKind::Local),
            ("bitwarden", CredsProviderKind::Bitwarden),
            ("infisical", CredsProviderKind::Infisical),
        ] {
            let toml = format!("{MINIMAL}\ncreds_provider = \"{value}\"\n");
            let cfg = GatewayConfig::from_toml(&toml).expect("provider line must parse");
            assert_eq!(cfg.creds_provider, kind);
        }
    }

    #[test]
    fn rejects_unknown_creds_provider() {
        let toml = format!("{MINIMAL}\ncreds_provider = \"vault\"\n");
        let err = GatewayConfig::from_toml(&toml).unwrap_err();
        assert!(matches!(err, CoreError::Config(_)));
    }

    #[test]
    fn parses_pinned_hosts() {
        let toml = format!(
            r#"{MINIMAL}
[[hosts]]
host = "machineA"
host_key = "ssh-ed25519 AAAA_TEST machineA"

[[hosts]]
host = "machineB:2222"
host_key = "ssh-ed25519 AAAA_TEST machineB"
"#
        );
        let cfg = GatewayConfig::from_toml(&toml).expect("pinned hosts must parse");
        assert_eq!(cfg.hosts.len(), 2);
        assert_eq!(cfg.hosts[0].host, "machineA");
        assert_eq!(cfg.hosts[0].host_key, "ssh-ed25519 AAAA_TEST machineA");
        assert_eq!(cfg.hosts[1].host, "machineB:2222");
    }

    #[test]
    fn hosts_default_to_empty_for_old_toml() {
        let cfg = GatewayConfig::from_toml(MINIMAL).expect("old config must parse");
        assert!(cfg.hosts.is_empty());
    }

    #[test]
    fn host_entry_requires_both_fields() {
        let toml = format!("{MINIMAL}\n[[hosts]]\nhost = \"machineA\"\n");
        let err = GatewayConfig::from_toml(&toml).unwrap_err();
        assert!(matches!(err, CoreError::Config(_)), "{err}");
    }
}
