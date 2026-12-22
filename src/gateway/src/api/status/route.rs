//! `POST /api/status` route wiring.
use super::controller::get_status;
use crate::api::shared::AppState;
use axum::{routing::post, Router};

pub(crate) fn routes() -> Router<AppState> {
    Router::new().route("/status", post(get_status))
}
