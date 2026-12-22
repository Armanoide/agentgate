//! `POST /api/command` route wiring.
use super::controller::submit_command;
use crate::api::shared::AppState;
use axum::{routing::post, Router};

pub(crate) fn routes() -> Router<AppState> {
    Router::new().route("/command", post(submit_command))
}
