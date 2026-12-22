//! State, wire envelopes and the helpers every resource shares.

pub(crate) mod auth;

use crate::api::console::LoginLimiter;
use crate::auth::RegisteredKey;
use application::ports::{
    ApprovalStore, CredsProvider, GrantStore, LogStore, SessionStore, SignerClient, TargetExecutor,
    UserStore,
};
use axum::{
    http::StatusCode,
    response::{IntoResponse, Json, Response},
};
use domain::config::GatewayConfig;
use domain::model::ExitCode;
use domain::wire::CommandResponse;
use serde::Deserialize;
use serde_json::Value;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Cached chain-status payload guarded by a generation counter so a replay
/// that raced an invalidation cannot store a stale result.
#[derive(Default)]
pub struct ChainStatusCache {
    inner: Mutex<ChainStatusCacheInner>,
}

#[derive(Default)]
struct ChainStatusCacheInner {
    generation: u64,
    entry: Option<(Instant, Value)>,
}

impl ChainStatusCache {
    /// Fresh cached payload (if any) plus the generation it was read under.
    pub fn get(&self, ttl: Duration) -> (u64, Option<Value>) {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let fresh = inner
            .entry
            .as_ref()
            .and_then(|(at, value)| (at.elapsed() < ttl).then(|| value.clone()));
        (inner.generation, fresh)
    }

    /// Store `value` only if no invalidation happened since `generation` was read.
    pub fn set_if_generation(&self, generation: u64, value: Value) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.generation == generation {
            inner.entry = Some((Instant::now(), value));
        }
    }

    pub fn invalidate(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.generation = inner.generation.wrapping_add(1);
        inner.entry = None;
    }
}

/// Everything the handler needs: parsed config, registered keys and the
/// ports. The `MemoryLogStore` is shared via `Arc` so tests can read the
/// journal after the request completes.
#[derive(Clone)]
pub struct AppState {
    pub config: GatewayConfig,
    pub keys: Vec<RegisteredKey>,
    pub creds: Arc<dyn CredsProvider>,
    pub targets: Arc<dyn TargetExecutor>,
    pub logs: Arc<dyn LogStore>,
    pub grants: Arc<dyn GrantStore>,
    pub requests: Arc<dyn ApprovalStore>,
    pub signer: Arc<dyn SignerClient>,
    pub users: Arc<dyn UserStore>,
    pub sessions: Arc<dyn SessionStore>,
    /// Wakes the console SSE watchers after any queue mutation.
    pub queue_tx: tokio::sync::broadcast::Sender<()>,
    pub login_limiter: Arc<LoginLimiter>,
    /// Last chain-status payload; invalidated after any journal append.
    pub chain_cache: Arc<ChainStatusCache>,
}

/// Wire format — French field names as the contract documents.
#[derive(Debug, Deserialize)]
pub(crate) struct CommandRequest {
    pub command: String,
    pub host: String,
    pub user: String,
    /// Unix seconds embedded in the signed body — the freshness proof the
    /// signature alone cannot carry (a captured pair replays otherwise).
    pub ts: Option<u64>,
}

pub(crate) fn json_response(
    statut: &'static str,
    sortie: Option<String>,
    raison: Option<String>,
    code_retour: i32,
) -> Response {
    Json(CommandResponse {
        statut: statut.to_string(),
        sortie,
        raison,
        code_retour,
        id: None,
    })
    .into_response()
}

/// The "pending" envelope — the only one that carries a request id.
pub(crate) fn pending_response(id: String, code_retour: i32) -> Response {
    Json(CommandResponse {
        statut: "pending".to_string(),
        sortie: None,
        raison: None,
        code_retour,
        id: Some(id),
    })
    .into_response()
}

/// The backend-failure envelope — 500, statut "error", code 9.
pub(crate) fn execution_error(stage: &str, e: domain::error::CoreError) -> Response {
    // shortcut: journal and creds failures also report code 9, until the
    // contract adds an internal error code
    tracing::error!(stage, error = %e, "gateway flow failed");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(CommandResponse {
            statut: "error".to_string(),
            sortie: None,
            raison: Some("execution failed".to_string()),
            code_retour: ExitCode::SshError.code(),
            id: None,
        }),
    )
        .into_response()
}
