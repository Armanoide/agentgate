//! Gateway configuration skeleton, loaded once from a versioned TOML file.
//! Parsing is pure (`from_toml`); reading the file is the caller's job —
//! core stays I/O-free.

use crate::error::CoreError;
use crate::grant::DEFAULT_GRANT_TTL;
use crate::request::{REQUEST_TTL, SAFETY_TTL_SECS};
use serde::Deserialize;
use std::fmt;
use std::path::PathBuf;

#[cfg(test)]
mod tests;
mod types;

pub use types::{AgentConfig, CredsProviderKind, HostConfig};

/// Split a bare `host:port` address; `host` keeps any earlier colons.
pub fn parse_host_port(addr: &str) -> Result<(&str, u16), CoreError> {
    let (host, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| CoreError::Config(format!("invalid host:port {addr}")))?;
    let port = port
        .parse::<u16>()
        .map_err(|_| CoreError::Config(format!("invalid host:port {addr}")))?;
    Ok((host, port))
}

/// Percent-encode a password for a URL userinfo (RFC 3986 unreserved kept).
fn encode_password(password: &str) -> String {
    password
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Postgres URL for the `agentgate` identity; absent password → trust form.
pub fn postgres_url(addr: &str, password: Option<&str>) -> String {
    match password {
        Some(p) => format!(
            "postgres://agentgate:{}@{addr}/agentgate",
            encode_password(p)
        ),
        None => format!("postgres://agentgate@{addr}/agentgate"),
    }
}

/// Redis URL for a bare `host:port`; absent password → no-credentials form.
pub fn redis_url(addr: &str, password: Option<&str>) -> String {
    match password {
        Some(p) => format!("redis://:{}@{addr}", encode_password(p)),
        None => format!("redis://{addr}"),
    }
}

/// Full gateway configuration.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    /// Agent-facing API listen address (TLS).
    pub listen: String,
    /// OpenBao (vault) address.
    pub bao_addr: String,
    /// Postgres 16 address (TCP).
    pub postgres_addr: String,
    /// Postgres password; absent → trust auth (sandbox shape).
    #[serde(default)]
    pub postgres_password: Option<String>,
    /// Redis address (TCP).
    pub redis_addr: String,
    /// Redis/Valkey password; absent → no AUTH.
    #[serde(default)]
    pub redis_password: Option<String>,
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
    /// Lifetime of a grant placed on a successful approval (default 5 min).
    #[serde(default = "default_grant_ttl_secs")]
    pub grant_ttl_secs: u64,
    /// Lifetime of an open approval request (default 5 min).
    #[serde(default = "default_request_ttl_secs")]
    pub request_ttl_secs: u64,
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
    /// File holding the operator token required on `/api/decision` (path, not secret).
    #[serde(default)]
    pub operator_token_file: Option<PathBuf>,
    /// Operator identity journaled as `decided_by` on `/api/decision`.
    #[serde(default = "default_operator_name")]
    pub operator_name: String,
}

impl fmt::Debug for GatewayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted = |p: &Option<String>| p.as_ref().map(|_| "<redacted>");
        f.debug_struct("GatewayConfig")
            .field("listen", &self.listen)
            .field("bao_addr", &self.bao_addr)
            .field("postgres_addr", &self.postgres_addr)
            .field("postgres_password", &redacted(&self.postgres_password))
            .field("redis_addr", &self.redis_addr)
            .field("redis_password", &redacted(&self.redis_password))
            .field("signer_socket", &self.signer_socket)
            .field("creds_provider", &self.creds_provider)
            .field("ssh_cert_ttl_secs", &self.ssh_cert_ttl_secs)
            .field("grant_ttl_secs", &self.grant_ttl_secs)
            .field("request_ttl_secs", &self.request_ttl_secs)
            .field("bao_ssh_sign_role", &self.bao_ssh_sign_role)
            .field("bao_client_cert", &self.bao_client_cert)
            .field("bao_client_key", &self.bao_client_key)
            .field("bao_ca_cert", &self.bao_ca_cert)
            .field("blacklist", &self.blacklist)
            .field("enforce_allowed_families", &self.enforce_allowed_families)
            .field("agents", &self.agents)
            .field("hosts", &self.hosts)
            .field("tls_cert", &self.tls_cert)
            .field("tls_key", &self.tls_key)
            .field("jobs_interval_secs", &self.jobs_interval_secs)
            .field("chain_state_file", &self.chain_state_file)
            .field("ntfy_url", &self.ntfy_url)
            .field("ntfy_topic", &self.ntfy_topic)
            .field("ntfy_user", &self.ntfy_user)
            .field("ntfy_password_file", &self.ntfy_password_file)
            .field("operator_token_file", &self.operator_token_file)
            .field("operator_name", &self.operator_name)
            .finish()
    }
}

fn default_ssh_cert_ttl_secs() -> u64 {
    600
}

fn default_grant_ttl_secs() -> u64 {
    DEFAULT_GRANT_TTL.as_secs()
}

fn default_request_ttl_secs() -> u64 {
    REQUEST_TTL.as_secs()
}

fn default_bao_ssh_sign_role() -> String {
    "ai-agent-role".to_string()
}

fn default_operator_name() -> String {
    "operator".to_string()
}

impl GatewayConfig {
    /// Parse gateway config from TOML text. An empty authorization matrix is valid.
    pub fn from_toml(text: &str) -> Result<Self, CoreError> {
        let mut config: Self =
            toml::from_str(text).map_err(|e| CoreError::Config(e.to_string()))?;
        config.operator_name = config.operator_name.trim().to_string();
        if config.operator_name.is_empty() {
            return Err(CoreError::Config(
                "operator_name must not be empty".to_string(),
            ));
        }
        if config.grant_ttl_secs == 0 || config.grant_ttl_secs > SAFETY_TTL_SECS {
            return Err(CoreError::Config(format!(
                "grant_ttl_secs must be in 1..={SAFETY_TTL_SECS} (got {})",
                config.grant_ttl_secs
            )));
        }
        if config.request_ttl_secs == 0 || config.request_ttl_secs > SAFETY_TTL_SECS {
            // An honest expires_at beyond the store's safety TTL would vanish
            // before the payload lapses.
            return Err(CoreError::Config(format!(
                "request_ttl_secs must be in 1..={SAFETY_TTL_SECS} (got {})",
                config.request_ttl_secs
            )));
        }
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
        for agent in &config.agents {
            for operation in &agent.allowed_operations {
                if !valid_operation(operation) {
                    return Err(CoreError::Config(format!(
                        "allowed_operations entry '{operation}' for agent '{}' must be \"restart docker <name>\" or \"restart systemctl <unit>.service\"",
                        agent.name
                    )));
                }
            }
        }
        Ok(config)
    }
}

/// Strict dispatcher line: `restart docker <name>` or `restart systemctl <unit>.service`.
pub fn valid_operation(line: &str) -> bool {
    let allowed_name = |name: &str| {
        let mut chars = name.chars();
        matches!(chars.next(), Some(c) if c.is_ascii_alphanumeric())
            && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    };
    if let Some(name) = line.strip_prefix("restart docker ") {
        return allowed_name(name);
    }
    if let Some(unit) = line.strip_prefix("restart systemctl ") {
        return unit.strip_suffix(".service").is_some_and(|stem| {
            let mut chars = stem.chars();
            matches!(chars.next(), Some(c) if c.is_ascii_alphanumeric())
                && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@' | '-'))
        });
    }
    false
}
