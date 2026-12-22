use super::super::store_error;
use super::HistoryParams;
use crate::api::shared::AppState;
use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Json, Response},
};
use domain::model::{HistoryRow, Level, LogFilter};
use serde_json::{json, Value};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[rustfmt::skip]
fn epoch_secs(ts: SystemTime) -> u64 {
    ts.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn bad_request(error: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({"error": error}))).into_response()
}

/// Build the shared `LogFilter` from query params; bad level or timestamp is a 400 message.
fn parse_history_filter(params: &HistoryParams) -> Result<LogFilter, String> {
    let level = match params.level.as_deref() {
        None => None,
        Some("LSafe") => Some(Level::LSafe),
        Some("LReview") => Some(Level::LReview),
        Some("LDanger") => Some(Level::LDanger),
        Some(_) => return Err("level must be LSafe, LReview or LDanger".into()),
    };
    let parse_ts = |name: &str, raw: Option<&str>| -> Result<Option<SystemTime>, String> {
        match raw {
            None => Ok(None),
            Some(v) => {
                let secs = v
                    .parse::<u64>()
                    .map_err(|_| format!("{name} must be a non-negative integer"))?;
                UNIX_EPOCH
                    .checked_add(Duration::from_secs(secs))
                    .map(Some)
                    .ok_or_else(|| format!("{name} out of range"))
            }
        }
    };
    Ok(LogFilter {
        agent: params.agent.clone(),
        target_host: params.host.clone(),
        level,
        pattern: params.pattern.clone(),
        from: parse_ts("from", params.from.as_deref())?,
        to: parse_ts("to", params.to.as_deref())?,
    })
}

fn history_row_json(row: &HistoryRow) -> Value {
    match row {
        HistoryRow::Command(r) => json!({
            "kind": "command",
            "ts": epoch_secs(r.ts),
            "agent": r.agent,
            "target_host": r.target_host,
            "level": r.level,
            "family": r.family,
            "command_raw": r.command_raw,
            "status": r.status,
            "exit_code": r.exit_code,
            "decision_id": r.decision_id,
        }),
        HistoryRow::Decision(r) => json!({
            "kind": "decision",
            "ts": epoch_secs(r.ts),
            "agent": r.agent,
            "target_host": r.target_host,
            "level": r.level,
            "family": r.family,
            "outcome": r.outcome,
            "decided_by": r.decided_by,
            "reason": r.reason,
        }),
    }
}

/// `GET /api/console/history?limit=&offset=&agent=&host=&level=&pattern=&from=&to=`
/// — one page of the merged journal timeline (commands + decisions), newest first.
pub(in super::super) async fn history(
    State(state): State<AppState>,
    Query(params): Query<HistoryParams>,
) -> Response {
    let limit = match params.limit.as_deref().map(str::parse::<i64>) {
        None => 50,
        Some(Ok(v)) if (1..=200).contains(&v) => v as usize,
        Some(_) => return bad_request("limit must be a valid integer between 1 and 200"),
    };
    let offset = match params.offset.as_deref().map(str::parse::<i64>) {
        None => 0,
        Some(Ok(v)) if v >= 0 => v as usize,
        Some(_) => return bad_request("offset must be a valid non-negative integer"),
    };
    let filter = match parse_history_filter(&params) {
        Ok(filter) => filter,
        Err(error) => return bad_request(&error),
    };
    let page = match state.logs.history_page(&filter, limit, offset).await {
        Ok(page) => page,
        Err(e) => return store_error("history", e),
    };
    let rows: Vec<Value> = page.rows.iter().map(history_row_json).collect();
    Json(json!({
        "entries": rows,
        "total": page.total,
        "limit": limit,
        "offset": offset,
    }))
    .into_response()
}
