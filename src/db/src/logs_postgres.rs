//! Postgres adapter for the `LogStore` port: two append-only chained tables.
//! The hash chain is domain's (`row_hash` + `Canonical`) — this adapter only
//! serializes appends (advisory lock) so two concurrent writers cannot fork
//! the chain by reading the same head.

use application::ports::LogStore;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::config::GatewayConfig;
use domain::error::CoreError;
use domain::hash_chain::{row_hash, Canonical, ChainEntry, GENESIS_HASH};
use domain::model::{
    CommandRecord, CommandStatus, DecisionOutcome, DecisionRecord, Level, LogFilter,
};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, SystemTime};
use tokio::sync::OnceCell;
use tokio_postgres::{NoTls, Row};
use uuid::Uuid;

/// Idempotent DDL — decisions first, commands references it. `request_ref`
/// exists but is never written here (the approval console fills it later).
const DDL: &str = r#"
CREATE TABLE IF NOT EXISTS decisions (
    id uuid PRIMARY KEY,
    ts timestamptz NOT NULL,
    agent text NOT NULL,
    target_host text NOT NULL,
    family text NOT NULL,
    level text NOT NULL CHECK (level IN ('LSafe','LReview','LDanger')),
    outcome text NOT NULL CHECK (outcome IN ('approved','denied','auto_grant','expired')),
    decided_by text NOT NULL,
    reason text,
    grant_ttl_seconds int,
    request_ref text,
    prev_hash text NOT NULL,
    hash text NOT NULL
);
CREATE TABLE IF NOT EXISTS commands (
    id uuid PRIMARY KEY,
    ts timestamptz NOT NULL,
    agent text NOT NULL,
    target_host text NOT NULL,
    level text NOT NULL CHECK (level IN ('LSafe','LReview','LDanger')),
    family text NOT NULL,
    command_raw text NOT NULL,
    status text NOT NULL CHECK (status IN ('executed','denied','pending','out_of_allowlist')),
    exit_code int,
    decision_id uuid REFERENCES decisions(id),
    prev_hash text NOT NULL,
    hash text NOT NULL
);
"#;

pub struct PostgresLogStore {
    addr: String,
    schema: OnceCell<()>,
}

impl PostgresLogStore {
    /// `postgres_addr` is a bare host:port — construction does no I/O, it
    /// only proves the addr parses. Trust auth, no password: sandbox shape;
    /// prod credentials arrive with the production wiring.
    pub fn from_config(config: &GatewayConfig) -> Result<Self, CoreError> {
        let bad = || CoreError::Config(format!("postgres addr: {}", config.postgres_addr));
        let (_host, port) = config.postgres_addr.rsplit_once(':').ok_or_else(bad)?;
        port.parse::<u16>().map_err(|e| {
            CoreError::Config(format!("postgres addr {}: {e}", config.postgres_addr))
        })?;
        Ok(Self {
            addr: config.postgres_addr.clone(),
            schema: OnceCell::new(),
        })
    }

    fn url(&self) -> String {
        format!("postgres://agentgate@{}/agentgate", self.addr)
    }

    /// One fresh connection per op — reconnect-per-op is deliberate: a
    /// connection that outlives a Postgres restart would poison every call.
    async fn connect(&self) -> Result<tokio_postgres::Client, CoreError> {
        let mut config = self
            .url()
            .parse::<tokio_postgres::Config>()
            .map_err(|e| CoreError::Config(format!("postgres addr {}: {e}", self.addr)))?;
        // Bounded: a black-holed Postgres must not hang the authorization path.
        config.connect_timeout(std::time::Duration::from_secs(2));
        let (client, connection) = config
            .connect(NoTls)
            .await
            .map_err(|e| CoreError::LogStore(format!("postgres connect {}: {e}", self.addr)))?;
        // The client is inert unless its connection task is driven.
        tokio::spawn(async move {
            if let Err(e) = connection.await {
                tracing::warn!("postgres connection closed: {e}");
            }
        });
        Ok(client)
    }

    /// Runs once per store instance; OnceCell serializes concurrent callers.
    async fn ensure_schema(&self) -> Result<(), CoreError> {
        self.schema
            .get_or_try_init(|| async {
                let client = self.connect().await?;
                client
                    .batch_execute(DDL)
                    .await
                    .map_err(|e| CoreError::LogStore(format!("schema: {e}")))
            })
            .await?;
        Ok(())
    }

    /// Serialize appends on a transaction-scoped advisory lock, chain onto
    /// the head, insert — all in one transaction. The head is found by
    /// linkage (the row no other row points to), not by timestamp — ts is
    /// the command's time, not insertion order, so a backfilled or
    /// concurrently-appended row would fork a ts-ordered chain.
    async fn append(
        &self,
        lock_key: &str,
        head_sql: &str,
        insert_sql: &str,
        canonical: &str,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> Result<(), CoreError> {
        let mut client = self.connect().await?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| CoreError::LogStore(format!("begin: {e}")))?;
        tx.execute("SELECT pg_advisory_xact_lock(hashtext($1))", &[&lock_key])
            .await
            .map_err(|e| CoreError::LogStore(format!("advisory lock: {e}")))?;
        // shortcut: full scan per append, upgrade to a sequence column past ~100k rows
        let head_rows = tx
            .query(head_sql, &[])
            .await
            .map_err(|e| CoreError::LogStore(format!("chain head: {e}")))?;
        if head_rows.len() > 1 {
            return Err(CoreError::LogStore(
                "chain forked: multiple heads — manual inspection required".into(),
            ));
        }
        let head: Option<String> = head_rows.first().map(|row| row.get(0));
        let prev_hash = head.unwrap_or_else(|| GENESIS_HASH.to_string());
        let hash = row_hash(&prev_hash, canonical);
        let mut all: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            Vec::with_capacity(params.len() + 2);
        all.extend_from_slice(params);
        all.push(&prev_hash);
        all.push(&hash);
        tx.execute(insert_sql, all.as_slice())
            .await
            .map_err(|e| CoreError::LogStore(format!("insert: {e}")))?;
        tx.commit()
            .await
            .map_err(|e| CoreError::LogStore(format!("commit: {e}")))?;
        Ok(())
    }
}

#[async_trait]
impl LogStore for PostgresLogStore {
    async fn append_command(&self, record: &CommandRecord) -> Result<(), CoreError> {
        self.ensure_schema().await?;
        let id = Uuid::new_v4();
        let ts = DateTime::<Utc>::from(record.ts);
        let decision_id = record
            .decision_id
            .as_deref()
            .map(Uuid::parse_str)
            .transpose()
            .map_err(|e| CoreError::LogStore(format!("decision_id: {e}")))?;
        self.append(
            "agentgate-commands",
            "SELECT hash FROM commands WHERE hash NOT IN (SELECT prev_hash FROM commands)",
            "INSERT INTO commands (id, ts, agent, target_host, level, family, command_raw, status, exit_code, decision_id, prev_hash, hash) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
            &record.canonical(),
            &[
                &id,
                &ts,
                &record.agent,
                &record.target_host,
                &level_name(record.level),
                &record.family,
                &record.command_raw,
                &status_name(record.status),
                &record.exit_code,
                &decision_id,
            ],
        )
        .await
    }

    async fn append_decision(&self, record: &DecisionRecord) -> Result<(), CoreError> {
        self.ensure_schema().await?;
        let id = Uuid::new_v4();
        let ts = DateTime::<Utc>::from(record.ts);
        // The column is an int of seconds — the hash covers the same seconds.
        let grant_ttl_seconds = record.grant_ttl.map(|ttl| ttl.as_secs() as i32);
        self.append(
            "agentgate-decisions",
            "SELECT hash FROM decisions WHERE hash NOT IN (SELECT prev_hash FROM decisions)",
            "INSERT INTO decisions (id, ts, agent, target_host, family, level, outcome, decided_by, reason, grant_ttl_seconds, prev_hash, hash) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
            &record.canonical(),
            &[
                &id,
                &ts,
                &record.agent,
                &record.target_host,
                &record.family,
                &level_name(record.level),
                &outcome_name(record.outcome),
                &record.decided_by,
                &record.reason,
                &grant_ttl_seconds,
            ],
        )
        .await
    }

    async fn search(&self, filter: &LogFilter) -> Result<Vec<CommandRecord>, CoreError> {
        self.ensure_schema().await?;
        // Bind filter values first: the args slice borrows them.
        let agent = filter.agent.as_deref();
        let host = filter.target_host.as_deref();
        let level = filter.level.map(level_name);
        let pattern = filter.pattern.as_deref();
        let from = filter.from.map(DateTime::<Utc>::from);
        let to = filter.to.map(DateTime::<Utc>::from);

        let mut clauses: Vec<String> = Vec::new();
        let mut args: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = Vec::new();
        if let Some(v) = &agent {
            args.push(v);
            clauses.push(format!("agent = ${}", args.len()));
        }
        if let Some(v) = &host {
            args.push(v);
            clauses.push(format!("target_host = ${}", args.len()));
        }
        if let Some(v) = &level {
            args.push(v);
            clauses.push(format!("level = ${}", args.len()));
        }
        if let Some(v) = &pattern {
            // position() is a plain substring match like the fake — no LIKE wildcard semantics.
            args.push(v);
            clauses.push(format!("position(${0} IN command_raw) > 0", args.len()));
        }
        if let Some(v) = &from {
            args.push(v);
            clauses.push(format!("ts >= ${}", args.len()));
        }
        if let Some(v) = &to {
            args.push(v);
            clauses.push(format!("ts <= ${}", args.len()));
        }

        let mut sql = String::from(
            "SELECT id, ts, agent, target_host, level, family, command_raw, status, exit_code, decision_id FROM commands",
        );
        if !clauses.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&clauses.join(" AND "));
        }
        sql.push_str(" ORDER BY ts ASC, id ASC");
        let rows = self
            .connect()
            .await?
            .query(&sql, args.as_slice())
            .await
            .map_err(|e| CoreError::LogStore(format!("search: {e}")))?;
        rows.iter().map(command_from_row).collect()
    }

    async fn chain_commands(&self) -> Result<Vec<ChainEntry<CommandRecord>>, CoreError> {
        self.ensure_schema().await?;
        let sql = "SELECT id, ts, agent, target_host, level, family, command_raw, status, exit_code, decision_id, prev_hash, hash FROM commands ORDER BY id ASC";
        let rows = self
            .connect()
            .await?
            .query(sql, &[])
            .await
            .map_err(|e| CoreError::LogStore(format!("chain_commands: {e}")))?;
        let entries: Result<Vec<ChainEntry<CommandRecord>>, CoreError> =
            rows.iter().map(command_chain_from_row).collect();
        Ok(order_by_linkage(entries?))
    }

    async fn chain_decisions(&self) -> Result<Vec<ChainEntry<DecisionRecord>>, CoreError> {
        self.ensure_schema().await?;
        let sql = "SELECT id, ts, agent, target_host, family, level, outcome, decided_by, reason, grant_ttl_seconds, prev_hash, hash FROM decisions ORDER BY id ASC";
        let rows = self
            .connect()
            .await?
            .query(sql, &[])
            .await
            .map_err(|e| CoreError::LogStore(format!("chain_decisions: {e}")))?;
        let entries: Result<Vec<ChainEntry<DecisionRecord>>, CoreError> =
            rows.iter().map(decision_chain_from_row).collect();
        Ok(order_by_linkage(entries?))
    }
}

/// Order chained rows by linkage — the tip (row no other row points to), walk
/// prev_hash back to genesis, then reverse to genesis-first. A broken chain
/// stops the walk at the missing link; rows the walk never reaches (forked or
/// disconnected) are appended in id order so `Chain::verify` reports them.
/// Never panics, never hangs.
fn order_by_linkage<T: Clone>(entries: Vec<ChainEntry<T>>) -> Vec<ChainEntry<T>> {
    if entries.is_empty() {
        return entries;
    }
    let by_hash: HashMap<&str, usize> = entries
        .iter()
        .enumerate()
        .map(|(i, e)| (e.hash.as_str(), i))
        .collect();
    let referenced: HashSet<&str> = entries.iter().map(|e| e.prev_hash.as_str()).collect();
    let Some(tip) = entries
        .iter()
        .position(|e| !referenced.contains(e.hash.as_str()))
    else {
        // every row is referenced (a cycle): keep the id order and let
        // verify() report the broken chain.
        return entries;
    };
    let mut walk = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    let mut current = entries[tip].hash.as_str();
    loop {
        if !seen.insert(current) {
            break;
        }
        let Some(&i) = by_hash.get(current) else {
            break;
        };
        walk.push(i);
        if entries[i].prev_hash == GENESIS_HASH {
            break;
        }
        current = entries[i].prev_hash.as_str();
    }
    let reachable: HashSet<usize> = walk.iter().copied().collect();
    let mut out: Vec<ChainEntry<T>> = walk.iter().rev().map(|&i| entries[i].clone()).collect();
    for (i, entry) in entries.into_iter().enumerate() {
        if !reachable.contains(&i) {
            out.push(entry);
        }
    }
    out
}

fn command_from_row(row: &Row) -> Result<CommandRecord, CoreError> {
    Ok(CommandRecord {
        ts: SystemTime::from(row.get::<_, DateTime<Utc>>(1)),
        agent: row.get(2),
        target_host: row.get(3),
        level: parse_level(row.get(4))?,
        family: row.get(5),
        command_raw: row.get(6),
        status: parse_status(row.get(7))?,
        exit_code: row.get(8),
        decision_id: row.get::<_, Option<Uuid>>(9).map(|id| id.to_string()),
    })
}

// Column name mapping mirrors domain's hash_chain — the text+CHECK columns
// store these exact strings; CHECK keeps the DB honest on the way in.
fn command_chain_from_row(row: &Row) -> Result<ChainEntry<CommandRecord>, CoreError> {
    Ok(ChainEntry {
        record: command_from_row(row)?,
        prev_hash: row.get(10),
        hash: row.get(11),
    })
}

fn decision_from_row(row: &Row) -> Result<DecisionRecord, CoreError> {
    Ok(DecisionRecord {
        ts: SystemTime::from(row.get::<_, DateTime<Utc>>(1)),
        agent: row.get(2),
        target_host: row.get(3),
        family: row.get(4),
        level: parse_level(row.get(5))?,
        outcome: parse_outcome(row.get(6))?,
        decided_by: row.get(7),
        reason: row.get(8),
        // clamp negatives to zero — a negative i32 would wrap u64 otherwise
        grant_ttl: row
            .get::<_, Option<i32>>(9)
            .map(|secs| Duration::from_secs(secs.max(0) as u64)),
    })
}

fn decision_chain_from_row(row: &Row) -> Result<ChainEntry<DecisionRecord>, CoreError> {
    Ok(ChainEntry {
        record: decision_from_row(row)?,
        prev_hash: row.get(10),
        hash: row.get(11),
    })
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

fn parse_outcome(text: &str) -> Result<DecisionOutcome, CoreError> {
    match text {
        "approved" => Ok(DecisionOutcome::Approved),
        "denied" => Ok(DecisionOutcome::Denied),
        "auto_grant" => Ok(DecisionOutcome::AutoGrant),
        "expired" => Ok(DecisionOutcome::Expired),
        other => Err(CoreError::LogStore(format!("unknown outcome: {other}"))),
    }
}

fn parse_level(text: &str) -> Result<Level, CoreError> {
    match text {
        "LSafe" => Ok(Level::LSafe),
        "LReview" => Ok(Level::LReview),
        "LDanger" => Ok(Level::LDanger),
        other => Err(CoreError::LogStore(format!("unknown level: {other}"))),
    }
}

fn parse_status(text: &str) -> Result<CommandStatus, CoreError> {
    match text {
        "executed" => Ok(CommandStatus::Executed),
        "denied" => Ok(CommandStatus::Denied),
        "pending" => Ok(CommandStatus::Pending),
        "out_of_allowlist" => Ok(CommandStatus::OutOfAllowlist),
        other => Err(CoreError::LogStore(format!("unknown status: {other}"))),
    }
}

/// Factory mirroring `build_grant_store` — not wired into the binary yet.
pub fn build_log_store(config: &GatewayConfig) -> Result<Box<dyn LogStore>, CoreError> {
    Ok(Box::new(PostgresLogStore::from_config(config)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn toml_with_pg(addr: &str) -> GatewayConfig {
        GatewayConfig::from_toml(&format!(
            r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "{addr}"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
"#
        ))
        .expect("config must parse")
    }

    #[test]
    fn builds_from_bare_host_port_without_io() {
        // construction is lazy — no postgres needs to be listening here
        assert!(build_log_store(&toml_with_pg("127.0.0.1:5432")).is_ok());
    }

    #[test]
    fn unparseable_addr_is_a_config_error() {
        let err = match build_log_store(&toml_with_pg("[:::bad]")) {
            Ok(_) => panic!("bad addr must not construct"),
            Err(e) => e,
        };
        assert!(matches!(err, CoreError::Config(_)), "{err}");
    }

    #[tokio::test]
    async fn unreachable_postgres_fails_as_log_store_error() {
        let store = build_log_store(&toml_with_pg("127.0.0.1:1")).expect("store");
        let err = store
            .search(&LogFilter::default())
            .await
            .expect_err("unreachable postgres must fail");
        assert!(matches!(err, CoreError::LogStore(_)), "{err}");
    }
}
