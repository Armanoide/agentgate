//! The eight ports (I/O boundaries). Adapters live in the `db` and `memory`
//! crates; tests run against the in-memory adapters in `memory`.

use async_trait::async_trait;
use domain::error::CoreError;
use domain::hash_chain::ChainEntry;
use domain::model::{
    ApprovalRequest, Command, CommandRecord, DecisionRecord, ExecOutput, Grant, LogFilter,
    SignatureRequest, SshCreds,
};
use std::time::Duration;

/// Port: SSH credential retrieval (OpenBao / local / Bitwarden / Infisical).
#[async_trait]
pub trait CredsProvider: Send + Sync {
    /// Obtain SSH creds for (target, user) and their remaining TTL.
    async fn get_ssh_creds(
        &self,
        target_host: &str,
        user: &str,
    ) -> Result<(SshCreds, Duration), CoreError>;
}

/// Port: grant storage (Redis adapter, native TTL).
#[async_trait]
pub trait GrantStore: Send + Sync {
    /// Store a grant for (agent, family, host) with the given TTL.
    async fn put(&self, grant: &Grant, ttl: Duration) -> Result<(), CoreError>;

    /// Remaining TTL of a valid grant, `None` if absent or expired.
    async fn check(
        &self,
        agent: &str,
        family: &str,
        target_host: &str,
    ) -> Result<Option<Duration>, CoreError>;
}

/// Port: journal storage (Postgres 16 adapter, hash chain).
#[async_trait]
pub trait LogStore: Send + Sync {
    /// Append one command row.
    async fn append_command(&self, record: &CommandRecord) -> Result<(), CoreError>;

    /// Append one decision row.
    async fn append_decision(&self, record: &DecisionRecord) -> Result<(), CoreError>;

    /// Search command rows by filter.
    async fn search(&self, filter: &LogFilter) -> Result<Vec<CommandRecord>, CoreError>;

    /// The full chained journal, oldest first — records paired with their
    /// stored `prev_hash`/`hash`, so a caller can replay `Chain::verify`.
    async fn chain_commands(&self) -> Result<Vec<ChainEntry<CommandRecord>>, CoreError>;

    /// The decisions chain, same contract as `chain_commands`.
    async fn chain_decisions(&self) -> Result<Vec<ChainEntry<DecisionRecord>>, CoreError>;
}

/// Port: approval-request storage (Redis adapter, native TTL). The request
/// is an ephemeral ask — it unlocks nothing and expires on its own.
#[async_trait]
pub trait ApprovalStore: Send + Sync {
    /// Create a request for (agent, family, host) with the given TTL.
    /// Returns `true` when created, `false` when a request is already open
    /// for the same scope — a second submission is not a duplicate. The
    /// boolean is for callers and tests; the handler responds identically
    /// either way (exit 7 for both).
    async fn create(&self, request: &ApprovalRequest, ttl: Duration) -> Result<bool, CoreError>;

    /// The request currently open for (agent, family, host), if any — the
    /// second element is `true` when its configured request TTL has lapsed: the
    /// store answers expiry, the caller never compares clocks itself.
    /// The gateway, the console and the CLI read it.
    async fn get(
        &self,
        agent: &str,
        family: &str,
        target_host: &str,
    ) -> Result<Option<(ApprovalRequest, bool)>, CoreError>;

    /// Delete the request for (agent, family, host) — called by the CLI
    /// after approval so a re-run cannot approve twice. Idempotent:
    /// deleting an already-gone request succeeds.
    async fn delete(&self, agent: &str, family: &str, target_host: &str) -> Result<(), CoreError>;

    /// Map a request id to its scope record (agent/family/target_host) so the CLI
    /// can resolve an id back to a request. Returns false on id collision.
    async fn mapping_create(
        &self,
        id: &str,
        agent: &str,
        family: &str,
        target_host: &str,
    ) -> Result<bool, CoreError>;

    /// Resolve an id back to its scope record; None if unknown/absent.
    async fn mapping_get(&self, id: &str) -> Result<Option<(String, String, String)>, CoreError>;

    /// Delete the mapping; idempotent.
    async fn mapping_delete(&self, id: &str) -> Result<(), CoreError>;
}

/// Port: Unix-socket client to `agentgate-signer`. The gateway holds no
/// approval key — it can only ask.
#[async_trait]
pub trait SignerClient: Send + Sync {
    /// Ask the signer to sign a request; refused without a valid grant.
    async fn sign(&self, request: &SignatureRequest) -> Result<Vec<u8>, CoreError>;
}

/// Port: SSH execution on the target as user `agent`.
#[async_trait]
pub trait TargetExecutor: Send + Sync {
    /// Execute the command on the target with the given throwaway creds.
    async fn execute(&self, command: &Command, creds: &SshCreds) -> Result<ExecOutput, CoreError>;
}

/// Port: operator accounts (Postgres adapter). Passwords arrive pre-hashed —
/// hashing is the console use-case's job, never a caller's.
#[async_trait]
pub trait UserStore: Send + Sync {
    /// Number of accounts — the bootstrap policy reads it (0 = open).
    async fn count(&self) -> Result<usize, CoreError>;

    /// Create an account. A duplicate username must fail (unique constraint).
    async fn create(&self, username: &str, password_hash: &str) -> Result<(), CoreError>;

    /// Insert the first account only while the table is empty — `true` when
    /// created, `false` when an account already exists. Atomic: the emptiness
    /// test and the insert are one step (the Postgres adapter holds a
    /// transaction-scoped advisory lock across them), so two racing bootstraps
    /// cannot both win (a `count`-then-`create` pair can).
    async fn create_if_empty(&self, username: &str, password_hash: &str)
        -> Result<bool, CoreError>;

    /// The stored password hash for `username`, None if unknown.
    async fn get_by_username(&self, username: &str) -> Result<Option<String>, CoreError>;
}

/// Port: console sessions (Redis adapter, native TTL). A session is an
/// ephemeral proof of login — it unlocks nothing beyond the console.
#[async_trait]
pub trait SessionStore: Send + Sync {
    /// Store a session token for `username` with the given TTL.
    async fn create(&self, token: &str, username: &str, ttl: Duration) -> Result<(), CoreError>;

    /// The username behind a live token, None if absent or expired.
    async fn get(&self, token: &str) -> Result<Option<String>, CoreError>;

    /// Delete a session (logout). Idempotent.
    async fn delete(&self, token: &str) -> Result<(), CoreError>;
}
