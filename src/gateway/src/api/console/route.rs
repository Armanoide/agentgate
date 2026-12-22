//! Console route wiring: public account routes and session-protected views.

use super::accounts::{
    bootstrap, change_password_operator, get_session, list_sessions_operator, login_operator,
    logout, logout_all_operator, signup,
};
use super::session::{require_same_origin, require_session};
use super::views::{
    chain_status, classify_command, decide, events, health, history, list_agents, list_grants,
    list_queue, revoke_grant,
};
use crate::api::shared::AppState;
use axum::{
    routing::{get, post},
    Router,
};

pub(crate) fn routes(state: AppState) -> Router<AppState> {
    let public = Router::new()
        .route("/bootstrap", get(bootstrap))
        .route("/session", get(get_session))
        .route("/login", post(login_operator))
        .route("/signup", post(signup))
        .route("/logout", post(logout));
    let protected = Router::new()
        .route("/queue", get(list_queue))
        .route("/grants", get(list_grants))
        .route("/grants/revoke", post(revoke_grant))
        .route("/history", get(history))
        .route("/chain-status", get(chain_status))
        .route("/events", get(events))
        .route("/health", get(health))
        .route("/agents", get(list_agents))
        .route("/classify", post(classify_command))
        .route("/decide", post(decide))
        .route("/password", post(change_password_operator))
        .route("/logout-all", post(logout_all_operator))
        .route("/sessions", get(list_sessions_operator))
        .route_layer(axum::middleware::from_fn_with_state(state, require_session));
    public
        .merge(protected)
        .layer(axum::middleware::from_fn(require_same_origin))
}
