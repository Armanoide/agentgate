use chrono::{DateTime, Utc};
use domain::error::CoreError;
use domain::hash_chain::ChainEntry;
use domain::model::{
    CommandRecord, CommandStatus, DecisionOutcome, DecisionRecord, HistoryRow, Level,
};
use std::time::{Duration, SystemTime};
use tokio_postgres::Row;
use uuid::Uuid;

pub(super) fn command_from_row(row: &Row) -> Result<CommandRecord, CoreError> {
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
pub(super) fn command_chain_from_row(row: &Row) -> Result<ChainEntry<CommandRecord>, CoreError> {
    Ok(ChainEntry {
        record: command_from_row(row)?,
        prev_hash: row.get(10),
        hash: row.get(11),
    })
}

pub(super) fn decision_from_row(row: &Row) -> Result<DecisionRecord, CoreError> {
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

pub(super) fn decision_chain_from_row(row: &Row) -> Result<ChainEntry<DecisionRecord>, CoreError> {
    Ok(ChainEntry {
        record: decision_from_row(row)?,
        prev_hash: row.get(10),
        hash: row.get(11),
    })
}

pub(super) fn history_row_from_row(row: &Row) -> Result<HistoryRow, CoreError> {
    let ts: DateTime<Utc> = row.get("ts");
    let level = parse_level(row.get("level"))?;
    match row.get::<_, String>("kind").as_str() {
        "command" => Ok(HistoryRow::Command(CommandRecord {
            ts: SystemTime::from(ts),
            agent: row.get("agent"),
            target_host: row.get("target_host"),
            level,
            family: row.get("family"),
            command_raw: row.get("command_raw"),
            status: parse_status(row.get("status"))?,
            exit_code: row.get("exit_code"),
            decision_id: row
                .get::<_, Option<Uuid>>("decision_id")
                .map(|id| id.to_string()),
        })),
        "decision" => Ok(HistoryRow::Decision(DecisionRecord {
            ts: SystemTime::from(ts),
            agent: row.get("agent"),
            target_host: row.get("target_host"),
            family: row.get("family"),
            level,
            outcome: parse_outcome(row.get("outcome"))?,
            decided_by: row.get("decided_by"),
            reason: row.get("reason"),
            grant_ttl: row
                .get::<_, Option<i32>>("grant_ttl_seconds")
                .map(|secs| Duration::from_secs(secs.max(0) as u64)),
        })),
        other => Err(CoreError::LogStore(format!(
            "unknown history kind: {other}"
        ))),
    }
}

pub(super) fn level_name(level: Level) -> &'static str {
    match level {
        Level::LSafe => "LSafe",
        Level::LReview => "LReview",
        Level::LDanger => "LDanger",
    }
}

pub(super) fn status_name(status: CommandStatus) -> &'static str {
    match status {
        CommandStatus::Executed => "executed",
        CommandStatus::Denied => "denied",
        CommandStatus::Pending => "pending",
        CommandStatus::OutOfAllowlist => "out_of_allowlist",
    }
}

pub(super) fn outcome_name(outcome: DecisionOutcome) -> &'static str {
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
