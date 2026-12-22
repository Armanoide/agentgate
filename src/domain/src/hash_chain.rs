//! Hash chain: every journal row chains the previous row's hash over its own
//! canonical content, so a modified, deleted or inserted row breaks the chain
//! at a locatable position. Pure logic — no clock, no I/O: the caller injects
//! `ts` through the record.

use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::model::{CommandRecord, CommandStatus, DecisionOutcome, DecisionRecord, Level};

/// `prev_hash` of the first row of a chain — nothing precedes it.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// A chainable journal row: it renders the canonical content its hash is
/// computed over. Field order is part of the contract — reordering fields
/// re-hashes the whole chain.
pub trait Canonical {
    fn canonical(&self) -> String;
}

/// SHA-256 hex of `prev_hash` followed by the row's canonical content.
pub fn row_hash(prev_hash: &str, canonical: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(canonical.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// One chained row: the record plus its `prev_hash`/`hash` columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainEntry<T> {
    pub record: T,
    pub prev_hash: String,
    pub hash: String,
}

/// An append-only chain of journal rows, held in memory.
#[derive(Debug, Clone)]
pub struct Chain<T> {
    pub entries: Vec<ChainEntry<T>>,
}

impl<T> Default for Chain<T> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
        }
    }
}

/// Where a chain stops matching itself. `position` is the index of the first
/// lying row.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    #[error("row {position} content does not match its stored hash (modified row)")]
    ModifiedRow { position: usize },
    #[error("row {position} does not follow the previous row (inserted or deleted row)")]
    BrokenLink { position: usize },
}

impl<T: Canonical> Chain<T> {
    /// Hash `record` onto the current head and append it.
    pub fn append(&mut self, record: T) {
        let prev_hash = self.head().to_string();
        let hash = row_hash(&prev_hash, &record.canonical());
        self.entries.push(ChainEntry {
            record,
            prev_hash,
            hash,
        });
    }

    /// Hash of the last row — the anchor to compare against over time, since
    /// a full rewrite of every hash also yields an internally valid chain.
    pub fn head(&self) -> &str {
        self.entries
            .last()
            .map_or(GENESIS_HASH, |e| e.hash.as_str())
    }

    /// Recompute every row from the head and report the first position that
    /// lies.
    pub fn verify(&self) -> Result<(), ChainError> {
        let mut prev_hash = GENESIS_HASH;
        for (position, entry) in self.entries.iter().enumerate() {
            verify_row(position, prev_hash, entry)?;
            prev_hash = &entry.hash;
        }
        Ok(())
    }
}

/// Verify one row against its expected predecessor — the check `Chain::verify`
/// applies in a loop, exposed so a store can verify rows as it streams them.
pub fn verify_row<T: Canonical>(
    position: usize,
    prev_hash: &str,
    entry: &ChainEntry<T>,
) -> Result<(), ChainError> {
    if entry.prev_hash != prev_hash {
        return Err(ChainError::BrokenLink { position });
    }
    if entry.hash != row_hash(&entry.prev_hash, &entry.record.canonical()) {
        return Err(ChainError::ModifiedRow { position });
    }
    Ok(())
}

impl Canonical for CommandRecord {
    fn canonical(&self) -> String {
        let exit_code = self.exit_code.map(|code| code.to_string());
        let mut out = String::new();
        put_time(&mut out, &self.ts);
        put(&mut out, &self.agent);
        put(&mut out, &self.target_host);
        put(&mut out, level_name(self.level));
        put(&mut out, &self.family);
        put(&mut out, &self.command_raw);
        put(&mut out, status_name(self.status));
        put_opt(&mut out, exit_code.as_deref());
        put_opt(&mut out, self.decision_id.as_deref());
        out
    }
}

impl Canonical for DecisionRecord {
    fn canonical(&self) -> String {
        // The schema stores `grant_ttl_seconds` as an int — hash what the
        // store round-trips, not finer precision it will lose.
        let grant_ttl = self.grant_ttl.map(|ttl| ttl.as_secs().to_string());
        let mut out = String::new();
        put_time(&mut out, &self.ts);
        put(&mut out, &self.agent);
        put(&mut out, &self.target_host);
        put(&mut out, &self.family);
        put(&mut out, level_name(self.level));
        put(&mut out, outcome_name(self.outcome));
        put(&mut out, &self.decided_by);
        put_opt(&mut out, self.reason.as_deref());
        put_opt(&mut out, grant_ttl.as_deref());
        out
    }
}

/// Length-prefixed field (`len:value`) so concatenated fields cannot be
/// re-split into the same bytes.
fn put(out: &mut String, value: &str) {
    out.push_str(&value.len().to_string());
    out.push(':');
    out.push_str(value);
}

/// `None` is `-:` — a length token no value can produce, so it stays distinct
/// from the empty string.
fn put_opt(out: &mut String, value: Option<&str>) {
    match value {
        Some(value) => put(out, value),
        None => out.push_str("-:"),
    }
}

/// Timestamp as signed microseconds since the epoch — Postgres `timestamptz`
/// is microsecond precision, so a row read back from the store hashes exactly
/// as it was written.
fn put_time(out: &mut String, ts: &SystemTime) {
    let micros = ts.duration_since(UNIX_EPOCH).map_or_else(
        |e| -(e.duration().as_micros() as i128),
        |d| d.as_micros() as i128,
    );
    put(out, &micros.to_string());
}

fn level_name(level: Level) -> &'static str {
    match level {
        Level::LSafe => "LSafe",
        Level::LReview => "LReview",
        Level::LDanger => "LDanger",
    }
}

fn status_name(status: CommandStatus) -> &'static str {
    match status {
        CommandStatus::Executed => "executed",
        CommandStatus::Denied => "denied",
        CommandStatus::Pending => "pending",
        CommandStatus::OutOfAllowlist => "out_of_allowlist",
    }
}

fn outcome_name(outcome: DecisionOutcome) -> &'static str {
    match outcome {
        DecisionOutcome::Approved => "approved",
        DecisionOutcome::Denied => "denied",
        DecisionOutcome::AutoGrant => "auto_grant",
        DecisionOutcome::Expired => "expired",
    }
}
