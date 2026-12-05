//! Console JSON surface (`/console/*`): bootstrap, signup, login, session,
//! logout. The SPA calls these; the session travels in an HttpOnly cookie,
//! never in JavaScript-reachable storage.

use crate::api::shared::AppState;
use application::console::{
    bootstrap_signup, create_session, login, valid_session, BootstrapOutcome, INVALID_CREDENTIALS,
    SESSION_TTL,
};
use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use domain::error::CoreError;
use serde::Deserialize;
use serde_json::json;

const COOKIE_NAME: &str = "agentgate_session";

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/bootstrap", get(bootstrap))
        .route("/session", get(session))
        .route("/login", post(login_route))
        .route("/signup", post(signup))
        .route("/logout", post(logout))
}

#[derive(Deserialize)]
struct Credentials {
    username: String,
    password: String,
}

/// The session cookie — HttpOnly so no script can read it, SameSite=Lax as
/// the CSRF stance for a same-origin SPA, Secure only over TLS (plain HTTP on
/// a trusted LAN is legal and must keep working).
fn session_cookie(token: &str, max_age: u64, secure: bool) -> String {
    let mut cookie =
        format!("{COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}");
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .map(str::trim)
        .find_map(|c| c.strip_prefix(&format!("{name}=")))
        .filter(|v| !v.is_empty())
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": "not authenticated"})),
    )
        .into_response()
}

fn store_error(stage: &str, e: CoreError) -> Response {
    tracing::error!(stage, error = %e, "console backend failure");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({"error": "execution failed"})),
    )
        .into_response()
}

fn authenticated(status: StatusCode, username: &str, token: String, secure: bool) -> Response {
    (
        status,
        [(
            header::SET_COOKIE,
            session_cookie(&token, SESSION_TTL.as_secs(), secure),
        )],
        Json(json!({"username": username})),
    )
        .into_response()
}

/// `GET /console/bootstrap` — registration is open only while no account exists.
async fn bootstrap(State(state): State<AppState>) -> Response {
    match state.users.count().await {
        Ok(count) => Json(json!({"open": count == 0})).into_response(),
        Err(e) => store_error("bootstrap", e),
    }
}

/// `GET /console/session` — who am I, per the session cookie.
async fn session(State(state): State<AppState>, headers: HeaderMap) -> Response {
    match cookie(&headers, COOKIE_NAME) {
        Some(token) => match valid_session(&*state.sessions, token).await {
            Some(username) => Json(json!({"username": username})).into_response(),
            None => unauthorized(),
        },
        None => unauthorized(),
    }
}

/// `POST /console/login` — generic refusal on any credential miss; failed
/// attempts are logged with the username for audit.
async fn login_route(State(state): State<AppState>, Json(body): Json<Credentials>) -> Response {
    match login(
        &*state.users,
        &*state.sessions,
        &body.username,
        &body.password,
    )
    .await
    {
        Ok(token) => authenticated(
            StatusCode::OK,
            &body.username,
            token,
            state.config.tls_cert.is_some(),
        ),
        Err(CoreError::Config(msg)) if msg == INVALID_CREDENTIALS => {
            tracing::warn!(username = %body.username, "login failed");
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": INVALID_CREDENTIALS})),
            )
                .into_response()
        }
        Err(e) => store_error("login", e),
    }
}

/// `POST /console/signup` — first account only; closed behind it (403).
async fn signup(State(state): State<AppState>, Json(body): Json<Credentials>) -> Response {
    match bootstrap_signup(&*state.users, &body.username, &body.password).await {
        Ok(BootstrapOutcome::Created) => {
            match create_session(&*state.sessions, &body.username, SESSION_TTL).await {
                Ok(token) => authenticated(
                    StatusCode::CREATED,
                    &body.username,
                    token,
                    state.config.tls_cert.is_some(),
                ),
                Err(e) => store_error("session create", e),
            }
        }
        Ok(BootstrapOutcome::AlreadyRegistered) => (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "Registration closed"})),
        )
            .into_response(),
        // Config errors here are form-validation messages — honest 400s;
        // they describe the submission, never an account's existence.
        Err(CoreError::Config(msg)) => {
            (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response()
        }
        Err(e) => store_error("signup", e),
    }
}

/// `POST /console/logout` — delete the session, clear the cookie. Always 200:
/// a store failure must not strand the operator in a half-logged-out console.
async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(token) = cookie(&headers, COOKIE_NAME) {
        if let Err(e) = state.sessions.delete(token).await {
            tracing::warn!(error = %e, "session delete failed — cookie cleared anyway");
        }
    }
    (
        StatusCode::OK,
        [(
            header::SET_COOKIE,
            session_cookie("", 0, state.config.tls_cert.is_some()),
        )],
        Json(json!({"ok": true})),
    )
        .into_response()
}
