//! Gateway configuration skeleton, loaded once from a versioned TOML file.
//! Parsing is pure (`from_toml`); reading the file is the caller's job —
//! core stays I/O-free.

use crate::error::CoreError;
use serde::Deserialize;
use std::path::PathBuf;

/// Full gateway configuration (spec: "Configuration & placement").
#[derive(Debug, Clone, Deserialize)]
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
    /// L3 writes the gateway may execute (empty accepted — finalized at provisioning).
    #[serde(default)]
    pub write_list: Vec<String>,
    /// Authorization matrix + registered public keys, one entry per agent.
    #[serde(default)]
    pub agents: Vec<AgentConfig>,
}

/// One agent: its registered public key and what it may run where.
#[derive(Debug, Clone, Deserialize)]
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

impl GatewayConfig {
    /// Parse gateway config from TOML text. An empty authorization matrix is valid.
    pub fn from_toml(text: &str) -> Result<Self, CoreError> {
        toml::from_str(text).map_err(|e| CoreError::Config(e.to_string()))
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
        assert!(cfg.write_list.is_empty());
        assert!(
            cfg.agents.is_empty(),
            "empty authorization matrix is accepted"
        );
    }

    #[test]
    fn parses_full_config_with_matrix() {
        let toml = format!(
            r#"{MINIMAL}
write_list = ["docker restart", "systemctl restart"]

[[agents]]
name = "opencode"
public_key = "ssh-ed25519 AAAA_TEST opencode"
allowed_hosts = ["node1", "node2"]
allowed_families = ["docker restart"]
"#
        );
        let cfg = GatewayConfig::from_toml(&toml).expect("full config must parse");
        assert_eq!(cfg.write_list, ["docker restart", "systemctl restart"]);
        assert_eq!(cfg.agents.len(), 1);
        assert_eq!(cfg.agents[0].name, "opencode");
        assert_eq!(cfg.agents[0].allowed_hosts, ["node1", "node2"]);
    }

    #[test]
    fn rejects_missing_required_address() {
        let err = GatewayConfig::from_toml("listen = \"x\"").unwrap_err();
        assert!(matches!(err, CoreError::Config(_)));
    }
}
