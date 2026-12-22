//! `POST /api/decision` route wiring.
use super::controller::decide_request;
use crate::api::shared::AppState;
use axum::{routing::post, Router};

pub(crate) fn routes() -> Router<AppState> {
    Router::new().route("/decision", post(decide_request))
}
