//! Signer configuration — the minimal surface: socket, Redis, key.

use domain::config::parse_host_port;
use domain::error::CoreError;
use serde::Deserialize;
use std::fmt;
use std::path::PathBuf;

/// Signer configuration — the minimal surface: socket, Redis, key.
#[derive(Clone, Deserialize)]
pub struct SignerConfig {
    pub socket_path: PathBuf,
    /// Bare host:port (like the gateway's redis_addr) — scheme added here.
    pub redis_addr: String,
    /// Redis/Valkey password; absent → no AUTH.
    #[serde(default)]
    pub redis_password: Option<String>,
    /// Ed25519 signing key, OpenSSH format, owner-only readable.
    pub key_path: PathBuf,
    /// Group the socket is granted to (mode 0660). Absent → 0600 (owner only).
    #[serde(default)]
    pub socket_group: Option<String>,
}

impl fmt::Debug for SignerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted = self.redis_password.as_ref().map(|_| "<redacted>");
        f.debug_struct("SignerConfig")
            .field("socket_path", &self.socket_path)
            .field("redis_addr", &self.redis_addr)
            .field("redis_password", &redacted)
            .field("key_path", &self.key_path)
            .field("socket_group", &self.socket_group)
            .finish()
    }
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
        parse_host_port(&config.redis_addr)?;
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

    #[test]
    fn parses_optional_redis_password() {
        let cfg = SignerConfig::from_toml(
            "socket_path = \"/s\"\nredis_addr = \"127.0.0.1:6379\"\nkey_path = \"/k\"\nredis_password = \"p@ss:w/rd\"\n",
        )
        .expect("password key must parse");
        assert_eq!(cfg.redis_password.as_deref(), Some("p@ss:w/rd"));
        let cfg = SignerConfig::from_toml(
            "socket_path = \"/s\"\nredis_addr = \"127.0.0.1:6379\"\nkey_path = \"/k\"\n",
        )
        .expect("absent key defaults to None");
        assert!(cfg.redis_password.is_none());
    }

    #[test]
    fn redis_password_produces_encoded_redis_url_and_is_redacted_in_debug() {
        let cfg = SignerConfig::from_toml(
            "socket_path = \"/s\"\nredis_addr = \"127.0.0.1:6379\"\nkey_path = \"/k\"\nredis_password = \"p@ss:w/rd\"\n",
        )
        .expect("password key must parse");
        assert_eq!(
            domain::config::redis_url(&cfg.redis_addr, cfg.redis_password.as_deref()),
            "redis://:p%40ss%3Aw%2Frd@127.0.0.1:6379"
        );
        let dbg = format!("{cfg:?}");
        assert!(
            dbg.contains("redis_password: Some(\"<redacted>\")"),
            "{dbg}"
        );
        assert!(!dbg.contains("p@ss"), "{dbg}");
    }
}
