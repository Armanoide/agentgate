use crate::api::shared::AppState;
use axum::{
    extract::State,
    response::{IntoResponse, Json, Response},
};
use domain::error::CoreError;
use serde_json::json;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

static STARTED: OnceLock<Instant> = OnceLock::new();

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
pub(in super::super) async fn health(State(state): State<AppState>) -> Response {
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
pub(in super::super) async fn list_agents(State(state): State<AppState>) -> Response {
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
