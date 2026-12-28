use serde::Deserialize;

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
    /// Exact dispatcher operations for the target's policy.conf.
    #[serde(default)]
    pub allowed_operations: Vec<String>,
}

/// One target host and the pinned host key the gateway refuses everything else.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostConfig {
    pub host: String,
    /// Pinned host public key, OpenSSH format — compared at connect time.
    pub host_key: String,
}
