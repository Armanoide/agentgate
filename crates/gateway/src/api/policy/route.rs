//! `GET /api/policy` route wiring.
use super::controller::get_policy;
use crate::api::shared::AppState;
use axum::{routing::get, Router};

pub(crate) fn routes() -> Router<AppState> {
    Router::new().route("/policy", get(get_policy))
}
