//! Agent-facing API front. One thin handler per request: signature auth →
//! classify → policy → fakes → redact → journal → respond. Classification,
//! policy and redaction stay pure in core; only wiring lives here.

mod command;
mod decision;
pub(crate) mod shared;
mod ssh;
mod status;

pub use shared::AppState;

use axum::Router;

/// The router. In-process tests exercise this directly via tower oneshot;
/// TLS is only for the real binary.
pub fn router(state: AppState) -> Router {
    Router::new()
        .merge(command::routes())
        .merge(status::routes())
        .merge(decision::routes())
        .with_state(state)
}
