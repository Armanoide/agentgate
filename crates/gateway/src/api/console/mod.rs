//! Console JSON surface (`/api/console/*`): bootstrap, signup, login, session,
//! logout, queue, live events. The SPA calls these; the session travels in an
//! HttpOnly cookie, never in JavaScript-reachable storage.

mod accounts;
mod route;
mod session;
mod views;

pub use accounts::LoginLimiter;

pub(crate) use route::routes;

use axum::{
    http::StatusCode,
    response::{IntoResponse, Json, Response},
};
use domain::error::CoreError;
use serde_json::json;

pub(super) fn store_error(stage: &str, e: CoreError) -> Response {
    tracing::error!(stage, error = %e, "console backend failure");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({"error": "execution failed"})),
    )
        .into_response()
}
