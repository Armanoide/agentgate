//! Signer configuration — the minimal surface: socket, Redis, key.

use domain::error::CoreError;
use serde::Deserialize;
use std::path::PathBuf;

/// Signer configuration — the minimal surface: socket, Redis, key.
#[derive(Debug, Clone, Deserialize)]
pub struct SignerConfig {
    pub socket_path: PathBuf,
    /// Bare host:port (like the gateway's redis_addr) — scheme added here.
    pub redis_addr: String,
    /// Ed25519 signing key, OpenSSH format, owner-only readable.
    pub key_path: PathBuf,
    /// Group the socket is granted to (mode 0660). Absent → 0600 (owner only).
    #[serde(default)]
    pub socket_group: Option<String>,
}

impl SignerConfig {
    /// Parse from TOML text — same pure pattern as the gateway config.
    pub fn from_toml(text: &str) -> Result<Self, CoreError> {
        let config: Self =
            toml::from_str(text).map_err(|e| CoreError::Config(format!("signer config: {e}")))?;
        if config.socket_path.as_os_str().is_empty() {
            return Err(CoreError::Config("socket_path is required".into()));
        }
        if config.key_path.as_os_str().is_empty() {
            return Err(CoreError::Config("key_path is required".into()));
        }
        let bad = || CoreError::Config(format!("redis addr: {}", config.redis_addr));
        let (_host, port) = config.redis_addr.rsplit_once(':').ok_or_else(bad)?;
        port.parse::<u16>().map_err(|_| bad())?;
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_requires_all_three_fields_and_parses_host_port() {
        let good = "socket_path = \"/run/agentgate/signer.sock\"\nredis_addr = \"127.0.0.1:6379\"\nkey_path = \"/etc/agentgate/signer_ed25519\"\n";
        assert!(SignerConfig::from_toml(good).is_ok());
        for bad in [
            "",
            "redis_addr = \"127.0.0.1:6379\"\nkey_path = \"/k\"",
            "socket_path = \"\"\nredis_addr = \"127.0.0.1:6379\"\nkey_path = \"/k\"",
            "socket_path = \"/s\"\nredis_addr = \"127.0.0.1\"\nkey_path = \"/k\"",
            "socket_path = \"/s\"\nredis_addr = \"host:notaport\"\nkey_path = \"/k\"",
            "socket_path = \"/s\"\nredis_addr = \"127.0.0.1:6379\"\nkey_path = \"\"",
        ] {
            assert!(
                matches!(SignerConfig::from_toml(bad), Err(CoreError::Config(_))),
                "must refuse: {bad:?}"
            );
        }
    }
}
