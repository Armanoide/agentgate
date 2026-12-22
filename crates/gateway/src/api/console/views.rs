//! Protected console views: queue, grants, history, chain status, SSE events,
//! health, agents, classify and decide.

use super::session::{authenticated_username, Operator};
use super::store_error;
use crate::api::shared::AppState;
use application::decision::{execute, DecisionDeps, DecisionOutcome};
use axum::{
    extract::{Extension, Query, State},
    http::{HeaderMap, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Json, Response,
    },
};
use domain::classification::classify;
use domain::error::CoreError;
use domain::hash_chain::{Canonical, Chain, ChainEntry, ChainError};
use domain::model::{ApprovalRequest, HistoryRow, Level, LogFilter};
use domain::wire::{DecisionKind, DecisionRequest};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static STARTED: OnceLock<Instant> = OnceLock::new();

/// The queue payload shared by `/queue` and the `/events` frames — one place
/// decides which fields the console sees.
fn queue_json(requests: Vec<(ApprovalRequest, u64)>) -> Value {
    let rows: Vec<_> = requests
        .into_iter()
        .map(|(r, expires_at)| {
            json!({
                "id": r.id,
                "agent": r.agent,
                "command_raw": r.command_raw,
                "target_host": r.target_host,
                "level": r.level,
                "created_at": r.created_at,
                "expires_at": expires_at,
            })
        })
        .collect();
    json!({ "requests": rows })
}

/// `GET /api/console/queue` — every live approval request for the operator view.
pub(super) async fn list_queue(State(state): State<AppState>) -> Response {
    match state.requests.list().await {
        Ok(requests) => Json(queue_json(requests)).into_response(),
        Err(e) => store_error("queue", e),
    }
}

/// `GET /api/console/grants` — every live grant for the operator view.
pub(super) async fn list_grants(State(state): State<AppState>) -> Response {
    match state.grants.list().await {
        Ok(grants) => {
            let rows: Vec<_> = grants
                .into_iter()
                .map(|(g, remaining)| {
                    json!({
                        "agent": g.agent,
                        "family": g.family,
                        "target_host": g.target_host,
                        "remaining_sec": remaining.as_secs(),
                    })
                })
                .collect();
            Json(json!({ "grants": rows })).into_response()
        }
        Err(e) => store_error("grants", e),
    }
}

#[derive(Deserialize)]
pub(super) struct RevokeGrantRequest {
    agent: String,
    family: String,
    target_host: String,
}

/// `POST /api/console/grants/revoke` — delete a grant of exact scope; an
/// unknown scope is an honest 404, the console refreshes either way.
pub(super) async fn revoke_grant(
    State(state): State<AppState>,
    Json(body): Json<RevokeGrantRequest>,
) -> Response {
    match state
        .grants
        .revoke(&body.agent, &body.family, &body.target_host)
        .await
    {
        Ok(true) => Json(json!({"revoked": true})).into_response(),
        #[rustfmt::skip]
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "not found"})),
        )
            .into_response(),
        Err(e) => store_error("grants", e),
    }
}

#[rustfmt::skip]
fn epoch_secs(ts: SystemTime) -> u64 {
    ts.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[derive(Deserialize)]
pub(super) struct HistoryParams {
    limit: Option<String>,
    offset: Option<String>,
    agent: Option<String>,
    host: Option<String>,
    level: Option<String>,
    pattern: Option<String>,
    from: Option<String>,
    to: Option<String>,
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
pub(super) async fn history(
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

/// One chain's honest verdict: replayed ok, the first lying row on broken,
/// a read failure on error — never an invented ok.
fn chain_report<T: Canonical>(result: Result<Vec<ChainEntry<T>>, CoreError>) -> Value {
    match result {
        Ok(entries) => {
            let count = entries.len();
            let chain = Chain { entries };
            match chain.verify() {
                Ok(()) => json!({"status": "ok", "count": count}),
                Err(e) => {
                    let position = match &e {
                        ChainError::ModifiedRow { position }
                        | ChainError::BrokenLink { position } => *position,
                    };
                    json!({"status": "broken", "count": count, "position": position, "reason": e.to_string()})
                }
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "chain-status: journal read failed");
            json!({"status": "error", "count": null, "reason": e.to_string()})
        }
    }
}

/// Cache TTL for chain-status; journal appends invalidate it explicitly.
const CHAIN_CACHE_TTL: Duration = Duration::from_secs(30);

/// `GET /api/console/chain-status` — replay both hash chains, read-only.
/// A partial read failure stays 200: the per-chain status is the honest answer.
pub(super) async fn chain_status(State(state): State<AppState>) -> Response {
    let (generation, cached) = state.chain_cache.get(CHAIN_CACHE_TTL);
    if let Some(value) = cached {
        return Json(value).into_response();
    }
    // shortcut: verify re-hashes every row (O(n)) and a cached result can be up
    // to 30 s stale after a direct store write; upgrade to event-driven
    // invalidation if more journal writers appear or the journal grows huge
    let commands = chain_report(state.logs.chain_commands().await);
    let decisions = chain_report(state.logs.chain_decisions().await);
    let value = json!({"commands": commands, "decisions": decisions});
    // transient read failures are not cached — the next call retries
    if value["commands"]["status"] != "error" && value["decisions"]["status"] != "error" {
        state
            .chain_cache
            .set_if_generation(generation, value.clone());
    }
    Json(value).into_response()
}

/// `GET /api/console/events` — SSE queue pushes: a snapshot on connect, then
/// one frame per queue bump or keep-alive tick. The session is revalidated
/// every cycle, so a logout or expiry ends the stream; store failures skip a
/// frame rather than kill it.
pub(super) async fn events(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let mut rx = state.queue_tx.subscribe();
    let stream = async_stream::stream! {
        // first tick fires immediately → snapshot on connect
        let mut ticker = tokio::time::interval(Duration::from_secs(10));
        loop {
            tokio::select! {
                _ = rx.recv() => {}
                _ = ticker.tick() => {}
            }
            if authenticated_username(&state, &headers).await.is_none() {
                return;
            }
            match state.requests.list().await {
                Ok(requests) => match Event::default().json_data(queue_json(requests)) {
                    Ok(ev) => yield Ok::<_, std::convert::Infallible>(ev),
                    Err(_) => continue,
                },
                Err(e) => {
                    tracing::warn!(error = %e, "events: queue relist failed — skip frame");
                    continue;
                }
            }
        }
    };
    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(10)))
        .into_response()
}

/// One dependency probe bounded to 2 s; only "ok"/"error" leaves the handler.
async fn probe(
    dep: &str,
    fut: impl std::future::Future<Output = Result<(), CoreError>>,
) -> &'static str {
    match tokio::time::timeout(Duration::from_secs(2), fut).await {
        Ok(Ok(())) => "ok",
        Ok(Err(e)) => {
            tracing::warn!(dep, error = %e, "health probe failed");
            "error"
        }
        Err(_) => {
            tracing::warn!(dep, "health probe timed out");
            "error"
        }
    }
}

/// `GET /api/console/health` — honest uptime/version/queue-depth and dependency probe.
pub(super) async fn health(State(state): State<AppState>) -> Response {
    let uptime_sec = STARTED.get_or_init(Instant::now).elapsed().as_secs();
    let (queue, postgres, valkey, signer, openbao) = tokio::join!(
        state.requests.list(),
        probe("postgres", state.logs.ping()),
        probe("valkey", state.requests.ping()),
        probe("signer", state.signer.ping()),
        probe("openbao", state.creds.ping()),
    );
    let queue_depth = match queue {
        Ok(requests) => Some(requests.len()),
        Err(e) => {
            tracing::warn!(error = %e, "health: queue list failed");
            None
        }
    };
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_sec": uptime_sec,
        "queue_depth": queue_depth,
        "dependencies": {
            "postgres": postgres,
            "valkey": valkey,
            "signer": signer,
            "openbao": openbao,
        },
    }))
    .into_response()
}

/// `GET /api/console/agents` — registered agents from config: public keys and scopes only.
pub(super) async fn list_agents(State(state): State<AppState>) -> Response {
    let rows: Vec<_> = state
        .config
        .agents
        .iter()
        .map(|a| {
            json!({
                "name": a.name,
                "public_key": a.public_key,
                "allowed_hosts": a.allowed_hosts,
                "allowed_families": a.allowed_families,
            })
        })
        .collect();
    Json(json!({ "agents": rows })).into_response()
}

#[derive(Deserialize)]
pub(super) struct ClassifyRequest {
    command: String,
}

/// `POST /api/console/classify` — dry-run of the pure domain classifier for the
/// Policies tab: read-only, no store touched, the session is the only guard.
pub(super) async fn classify_command(Json(body): Json<ClassifyRequest>) -> Response {
    let classification = classify(&body.command);
    Json(json!({
        "level": classification.level,
        "family": classification.family,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub(super) struct DecideBody {
    id: String,
    /// "approve" | "deny" — an unknown value is a serde error, never a default.
    kind: DecisionKind,
    #[serde(default)]
    reason: Option<String>,
}

/// `POST /api/console/decide` — the console's approve/deny, running through the
/// same guarded `decision::execute` as `/api/decision`. Legit outcomes are
/// all HTTP 200; the `statut` carries the verdict.
pub(super) async fn decide(
    State(state): State<AppState>,
    Extension(operator): Extension<Operator>,
    Json(input): Json<DecideBody>,
) -> Response {
    let request = DecisionRequest {
        id: input.id,
        decision: input.kind,
        decided_by: operator.0,
        reason: input.reason,
        // freshness is checked by the signed /api/decision handler only —
        // execute itself ignores ts; the console session is the guard here
        ts: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    };
    let deps = DecisionDeps {
        requests: &*state.requests,
        grants: &*state.grants,
        logs: &*state.logs,
        config: &state.config,
    };
    let outcome = execute(&deps, &request).await;
    state.chain_cache.invalidate();
    // the queue changed (closed or refused) — wake SSE watchers
    let _ = state.queue_tx.send(());
    match outcome {
        DecisionOutcome::Granted => Json(json!({"statut": "granted"})).into_response(),
        DecisionOutcome::Denied { raison } => {
            Json(json!({"statut": "denied", "raison": raison})).into_response()
        }
        DecisionOutcome::Expired { raison } => {
            Json(json!({"statut": "expired", "raison": raison})).into_response()
        }
        DecisionOutcome::Refused { raison, .. } => {
            Json(json!({"statut": "refused", "raison": raison})).into_response()
        }
    }
}
