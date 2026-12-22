use crate::api::shared::AppState;
use axum::{
    extract::State,
    response::{IntoResponse, Json, Response},
};
use domain::error::CoreError;
use domain::hash_chain::{Canonical, Chain, ChainEntry, ChainError};
use serde_json::{json, Value};
use std::time::Duration;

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
pub(in super::super) async fn chain_status(State(state): State<AppState>) -> Response {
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
