//! Core domain model: command levels, semantic exit codes, and the payloads
//! shared between gateway, signer, CLI and the port adapters.

use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime};

/// Classification level of a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Level {
    /// Safe consultation command — executed automatically, no approval.
    L1,
    /// Sensitive command — requires approval.
    L2,
    /// Write/destructive command — requires approval.
    L3,
}

/// Semantic return codes of the agent ↔ gateway contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitCode {
    /// `0` — ok.
    Ok = 0,
    /// `6` — refused (forbidden pattern, blacklisted, or not authorized).
    Refused = 6,
    /// `7` — approval required (request created, pending).
    ApprovalRequired = 7,
    /// `9` — SSH / connection error.
    SshError = 9,
}

impl ExitCode {
    /// The numeric exit code carried back to the agent.
    pub fn code(self) -> i32 {
        self as i32
    }
}

/// A command submitted by an agent to the gateway: `{commande, cible, user}`
/// plus the authenticated agent identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    /// Agent identity (public key registered in gateway config).
    pub agent: String,
    /// Target host the command runs on.
    pub target_host: String,
    /// Unix user on the target (MVP: `agent`).
    pub user: String,
    /// Raw command text as received.
    pub raw: String,
}

/// SSH credentials obtained through `CredsProvider` (MVP: throwaway cert).
#[derive(Debug, Clone)]
pub struct SshCreds {
    pub username: String,
    /// PEM private key used for the connection.
    pub private_key_pem: String,
    /// Optional signed SSH certificate (OpenBao flow).
    pub certificate_pem: Option<String>,
}

/// A time-boxed approval scope (agent, family, host).
/// The TTL is set at `put` time and reported remaining by `check`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub agent: String,
    /// Normalized operation family (verb + subcommand, e.g. `docker restart`).
    pub family: String,
    pub target_host: String,
}

/// An approval request created when a L2/L3 command has no valid grant:
/// the gateway's ask for the operator's decision, visible to the console.
/// It unlocks nothing — only a grant (created on approval) does. The 5-minute
/// window is enforced store-side (`expires_at` in the wire format), never
/// re-compared by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRequest {
    /// Agent identity (public key registered in gateway config).
    pub agent: String,
    /// Target host the command was submitted for.
    pub target_host: String,
    /// Normalized operation family.
    pub family: String,
    /// Classification level of the command.
    pub level: Level,
    /// Raw command text as received.
    pub command_raw: String,
    /// Host key pinned at creation time ("" when no pin) — the CLI re-checks
    /// it so a rotated key invalidates the open request.
    pub host_key: String,
}

/// Signature request sent to the signer through `SignerClient`.
#[derive(Debug, Clone)]
pub struct SignatureRequest {
    pub agent: String,
    pub family: String,
    pub target_host: String,
    /// Pinned host key the signature is bound to (OpenSSH format).
    pub host_key: String,
    /// Command text to sign.
    pub command_raw: String,
}

/// Raw output of an execution on a target (`TargetExecutor`).
#[derive(Debug, Clone, Default)]
pub struct ExecOutput {
    pub stdout: String,
    pub stderr: String,
    /// Target exit code.
    pub exit_code: i32,
}

/// Issue of a logged command — mirrors Postgres `commands.status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandStatus {
    Executed,
    Denied,
    Pending,
    OutOfAllowlist,
}

/// Outcome of a decision — mirrors Postgres `decisions.outcome`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionOutcome {
    Approved,
    Denied,
    AutoGrant,
    Expired,
}

/// One row of the command journal (schema `commands`; hash columns are
/// applied by the LogStore adapter).
#[derive(Debug, Clone)]
pub struct CommandRecord {
    pub ts: SystemTime,
    pub agent: String,
    pub target_host: String,
    pub level: Level,
    pub family: String,
    pub command_raw: String,
    pub status: CommandStatus,
    pub exit_code: Option<i32>,
    /// Associated decision id (`None` for auto L1).
    pub decision_id: Option<String>,
}

/// One row of the decision journal (schema `decisions`).
#[derive(Debug, Clone)]
pub struct DecisionRecord {
    pub ts: SystemTime,
    pub agent: String,
    pub target_host: String,
    pub family: String,
    pub level: Level,
    pub outcome: DecisionOutcome,
    /// The operator identity (`$USER`) · `auto_grant` · `policy_L1` · `timeout`.
    pub decided_by: String,
    /// Reason (mainly on refusal).
    pub reason: Option<String>,
    pub grant_ttl: Option<Duration>,
}

/// Search filters for `LogStore::search`.
#[derive(Debug, Clone, Default)]
pub struct LogFilter {
    pub agent: Option<String>,
    pub target_host: Option<String>,
    pub level: Option<Level>,
    /// Substring match on `command_raw`.
    pub pattern: Option<String>,
    pub from: Option<SystemTime>,
    pub to: Option<SystemTime>,
}
