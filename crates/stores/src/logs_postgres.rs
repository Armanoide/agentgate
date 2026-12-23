//! Postgres adapter for the `LogStore` port: two append-only chained tables.
//! The hash chain is domain's (`row_hash` + `Canonical`) — this adapter only
//! serializes appends (advisory lock) so two concurrent writers cannot fork
//! the chain by reading the same head. The tables are allocated at boot by
//! [`crate::migrations`] — this adapter never runs DDL.

use application::ports::LogStore;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::config::{parse_host_port, GatewayConfig};
use domain::error::CoreError;
use domain::hash_chain::{row_hash, Canonical, ChainEntry, GENESIS_HASH};
use domain::model::{CommandRecord, DecisionRecord, HistoryPage, HistoryRow, LogFilter};
use uuid::Uuid;

mod query;
mod row_mapping;
#[cfg(test)]
mod tests;

use query::{order_by_linkage, push_filter_clause};
use row_mapping::{
    command_chain_from_row, command_from_row, decision_chain_from_row, history_row_from_row,
    level_name, outcome_name, status_name,
};

pub struct PostgresLogStore {
    addr: String,
    password: Option<String>,
}

impl PostgresLogStore {
    /// `postgres_addr` is a bare host:port — construction does no I/O, it
    /// only proves the addr parses.
    pub fn from_config(config: &GatewayConfig) -> Result<Self, CoreError> {
        parse_host_port(&config.postgres_addr)?;
        Ok(Self {
            addr: config.postgres_addr.clone(),
            password: config.postgres_password.clone(),
        })
    }

    /// One fresh connection per op — reconnect-per-op rationale lives in
    /// [`crate::connect`].
    async fn connect(&self) -> Result<tokio_postgres::Client, CoreError> {
        crate::connect(&self.addr, self.password.as_deref()).await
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
    async fn ping(&self) -> Result<(), CoreError> {
        let client = self.connect().await?;
        client
            .query_one("SELECT 1", &[])
            .await
            .map_err(|e| CoreError::LogStore(format!("ping: {e}")))?;
        Ok(())
    }

    async fn append_command(&self, record: &CommandRecord) -> Result<(), CoreError> {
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
        // Bind filter values first: the args slice borrows them.
        let agent = filter.agent.as_deref();
        let host = filter.target_host.as_deref();
        let level = filter.level.map(level_name);
        let pattern = filter.pattern.as_deref();
        let from = filter.from.map(DateTime::<Utc>::from);
        let to = filter.to.map(DateTime::<Utc>::from);

        let mut clauses: Vec<String> = Vec::new();
        let mut args: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = Vec::new();
        push_filter_clause(
            &mut args,
            &mut [&mut clauses],
            agent.as_ref(),
            "agent = ${}",
        );
        push_filter_clause(
            &mut args,
            &mut [&mut clauses],
            host.as_ref(),
            "target_host = ${}",
        );
        push_filter_clause(
            &mut args,
            &mut [&mut clauses],
            level.as_ref(),
            "level = ${}",
        );
        // position() is a plain substring match like the fake — no LIKE wildcard semantics.
        push_filter_clause(
            &mut args,
            &mut [&mut clauses],
            pattern.as_ref(),
            "position(${} IN command_raw) > 0",
        );
        push_filter_clause(&mut args, &mut [&mut clauses], from.as_ref(), "ts >= ${}");
        push_filter_clause(&mut args, &mut [&mut clauses], to.as_ref(), "ts <= ${}");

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

    async fn history_page(
        &self,
        filter: &LogFilter,
        limit: usize,
        offset: usize,
    ) -> Result<HistoryPage, CoreError> {
        let limit =
            i64::try_from(limit).map_err(|e| CoreError::LogStore(format!("history limit: {e}")))?;
        let offset = i64::try_from(offset)
            .map_err(|e| CoreError::LogStore(format!("history offset: {e}")))?;

        let agent = filter.agent.as_deref();
        let host = filter.target_host.as_deref();
        let level = filter.level.map(level_name);
        let pattern = filter.pattern.as_deref();
        let from = filter.from.map(DateTime::<Utc>::from);
        let to = filter.to.map(DateTime::<Utc>::from);

        let mut args: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = Vec::new();
        let mut command_clauses: Vec<String> = Vec::new();
        let mut decision_clauses: Vec<String> = Vec::new();
        push_filter_clause(
            &mut args,
            &mut [&mut command_clauses, &mut decision_clauses],
            agent.as_ref(),
            "agent = ${}",
        );
        push_filter_clause(
            &mut args,
            &mut [&mut command_clauses, &mut decision_clauses],
            host.as_ref(),
            "target_host = ${}",
        );
        push_filter_clause(
            &mut args,
            &mut [&mut command_clauses, &mut decision_clauses],
            level.as_ref(),
            "level = ${}",
        );
        // position() is a plain substring match like the fake — no LIKE wildcard semantics.
        push_filter_clause(
            &mut args,
            &mut [&mut command_clauses],
            pattern.as_ref(),
            "position(${} IN command_raw) > 0",
        );
        if pattern.is_some() {
            // pattern matches command_raw only — decisions never qualify
            decision_clauses.push("false".into());
        }
        push_filter_clause(
            &mut args,
            &mut [&mut command_clauses, &mut decision_clauses],
            from.as_ref(),
            "ts >= ${}",
        );
        push_filter_clause(
            &mut args,
            &mut [&mut command_clauses, &mut decision_clauses],
            to.as_ref(),
            "ts <= ${}",
        );
        let where_clause = |clauses: &[String]| -> String {
            if clauses.is_empty() {
                String::new()
            } else {
                format!(" WHERE {}", clauses.join(" AND "))
            }
        };
        let command_where = where_clause(&command_clauses);
        let decision_where = where_clause(&decision_clauses);
        let filter_args = args.len();

        args.push(&limit);
        let limit_idx = args.len();
        args.push(&offset);
        let offset_idx = args.len();
        let client = self.connect().await?;
        // Equal ts: kind ASC puts commands before decisions (matching the in-memory
        // default); same-kind ties order by random uuid, not append order.
        let sql = format!(
            "SELECT * FROM (
            SELECT 'command' AS kind, ts, agent, target_host, level, family, command_raw, status, exit_code, decision_id, NULL::text AS outcome, NULL::text AS decided_by, NULL::text AS reason, NULL::int AS grant_ttl_seconds, id AS row_id FROM commands{command_where}
            UNION ALL
            SELECT 'decision' AS kind, ts, agent, target_host, level, family, NULL::text AS command_raw, NULL::text AS status, NULL::int AS exit_code, NULL::uuid AS decision_id, outcome, decided_by, reason, grant_ttl_seconds, id AS row_id FROM decisions{decision_where}
        ) t ORDER BY ts DESC, kind ASC, row_id DESC LIMIT ${limit_idx} OFFSET ${offset_idx}"
        );
        let rows = client
            .query(&sql, args.as_slice())
            .await
            .map_err(|e| CoreError::LogStore(format!("history_page: {e}")))?;
        let total_sql = format!(
            "SELECT (SELECT COUNT(*) FROM commands{command_where}) + (SELECT COUNT(*) FROM decisions{decision_where})"
        );
        let total: i64 = client
            .query_one(&total_sql, &args[..filter_args])
            .await
            .map_err(|e| CoreError::LogStore(format!("history total: {e}")))?
            .get(0);
        let rows: Result<Vec<HistoryRow>, CoreError> =
            rows.iter().map(history_row_from_row).collect();
        Ok(HistoryPage {
            rows: rows?,
            total: usize::try_from(total)
                .map_err(|e| CoreError::LogStore(format!("history total: {e}")))?,
        })
    }
}

/// Factory mirroring `build_grant_store`, wired by the gateway composition root.
pub fn build_log_store(config: &GatewayConfig) -> Result<Box<dyn LogStore>, CoreError> {
    Ok(Box::new(PostgresLogStore::from_config(config)?))
}
