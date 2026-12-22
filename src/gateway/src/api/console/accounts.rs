//! Console account surface: bootstrap, signup, login, session, logout,
//! password change, logout-all and session listing.

use super::session::{cookie, secure_cookies, session_cookie, unauthorized, Operator, COOKIE_NAME};
use super::store_error;
use crate::api::shared::AppState;
use application::console::{
    bootstrap_signup, create_session, login, valid_session, BootstrapOutcome, INVALID_CREDENTIALS,
    INVALID_CURRENT_PASSWORD, MAX_CREDENTIAL_CHARS, SESSION_TTL,
};
use axum::{
    extract::{Extension, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Json, Response},
};
use domain::error::CoreError;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAX_FAILED_ATTEMPTS: u32 = 5;
const FAILURE_WINDOW: Duration = Duration::from_secs(300);
const MAX_LIMITER_ENTRIES: usize = 1024;

/// Per-username login throttle: 5 failed attempts inside a 5-minute window
/// lock the username until the window expires.
// shortcut: in-memory per-process state (resets on restart, no cross-gateway
// sharing), bounded map with oldest evicted at MAX_LIMITER_ENTRIES, and
// per-username lockout lets an attacker who knows the operator name deny login
// for the window — accepted tradeoff for this alpha
#[derive(Default)]
pub struct LoginLimiter {
    failures: Mutex<HashMap<String, (u32, Instant)>>,
}

impl LoginLimiter {
    /// Counts an attempt and answers whether it may proceed; the lock is held
    /// across check and increment so concurrent attempts cannot bypass the cap.
    pub fn allow_attempt(&self, username: &str) -> bool {
        let mut failures = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        if failures.len() >= MAX_LIMITER_ENTRIES {
            failures.retain(|_, (_, first)| first.elapsed() < FAILURE_WINDOW);
        }
        if !failures.contains_key(username) {
            while failures.len() >= MAX_LIMITER_ENTRIES {
                let Some(oldest) = failures
                    .iter()
                    .min_by_key(|(_, (_, first))| *first)
                    .map(|(key, _)| key.clone())
                else {
                    break;
                };
                failures.remove(&oldest);
            }
        }
        let entry = failures
            .entry(username.to_string())
            .or_insert_with(|| (0, Instant::now()));
        if entry.1.elapsed() >= FAILURE_WINDOW {
            *entry = (1, Instant::now());
            return true;
        }
        if entry.0 >= MAX_FAILED_ATTEMPTS {
            return false;
        }
        entry.0 += 1;
        true
    }

    pub fn clear(&self, username: &str) {
        self.failures
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(username);
    }
}

#[derive(Deserialize)]
pub(super) struct Credentials {
    username: String,
    password: String,
}

#[derive(Deserialize)]
pub(super) struct PasswordChange {
    current_password: String,
    new_password: String,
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

/// `GET /api/console/bootstrap` — registration is open only while no account exists.
pub(super) async fn bootstrap(State(state): State<AppState>) -> Response {
    match state.users.count().await {
        Ok(count) => Json(json!({"open": count == 0})).into_response(),
        Err(e) => store_error("bootstrap", e),
    }
}

/// `GET /api/console/session` — who am I, per the session cookie.
pub(super) async fn get_session(State(state): State<AppState>, headers: HeaderMap) -> Response {
    match cookie(&headers, COOKIE_NAME) {
        Some(token) => match valid_session(&*state.sessions, token).await {
            Some(username) => Json(json!({"username": username})).into_response(),
            None => unauthorized(),
        },
        None => unauthorized(),
    }
}

/// `POST /api/console/login` — generic refusal on any credential miss; failed
/// attempts are logged with the username for audit.
pub(super) async fn login_operator(
    State(state): State<AppState>,
    Json(body): Json<Credentials>,
) -> Response {
    // oversized credentials are refused generically in application::login —
    // keep them out of the limiter map
    let oversized = body.username.chars().count() > MAX_CREDENTIAL_CHARS
        || body.password.chars().count() > MAX_CREDENTIAL_CHARS;
    if !oversized && !state.login_limiter.allow_attempt(&body.username) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, FAILURE_WINDOW.as_secs().to_string())],
            Json(json!({"error": "too many attempts, retry later"})),
        )
            .into_response();
    }
    match login(
        &*state.users,
        &*state.sessions,
        &body.username,
        &body.password,
    )
    .await
    {
        Ok(token) => {
            state.login_limiter.clear(&body.username);
            authenticated(
                StatusCode::OK,
                &body.username,
                token,
                secure_cookies(&state),
            )
        }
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

/// `POST /api/console/signup` — first account only; closed behind it (403).
pub(super) async fn signup(
    State(state): State<AppState>,
    Json(body): Json<Credentials>,
) -> Response {
    match bootstrap_signup(&*state.users, &body.username, &body.password).await {
        Ok(BootstrapOutcome::Created) => {
            match create_session(&*state.sessions, &body.username, SESSION_TTL).await {
                Ok(token) => authenticated(
                    StatusCode::CREATED,
                    &body.username,
                    token,
                    secure_cookies(&state),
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

/// `POST /api/console/logout` — delete the session, clear the cookie. Always 200:
/// a store failure must not strand the operator in a half-logged-out console.
pub(super) async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(token) = cookie(&headers, COOKIE_NAME) {
        if let Err(e) = state.sessions.delete(token).await {
            tracing::warn!(error = %e, "session delete failed — cookie cleared anyway");
        }
    }
    // wakes SSE watchers so a logout closes their streams without waiting a tick
    let _ = state.queue_tx.send(());
    (
        StatusCode::OK,
        [(
            header::SET_COOKIE,
            session_cookie("", 0, secure_cookies(&state)),
        )],
        Json(json!({"ok": true})),
    )
        .into_response()
}

/// `POST /api/console/password` — change the operator password; every session
/// is revoked and a fresh token is minted for the caller.
pub(super) async fn change_password_operator(
    State(state): State<AppState>,
    Extension(Operator(username)): Extension<Operator>,
    Json(body): Json<PasswordChange>,
) -> Response {
    let limiter_key = format!("password:{username}");
    if !state.login_limiter.allow_attempt(&limiter_key) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, FAILURE_WINDOW.as_secs().to_string())],
            Json(json!({"error": "too many attempts, retry later"})),
        )
            .into_response();
    }
    match application::console::change_password(
        &*state.users,
        &*state.sessions,
        &username,
        &body.current_password,
        &body.new_password,
    )
    .await
    {
        Ok(()) => match create_session(&*state.sessions, &username, SESSION_TTL).await {
            Ok(token) => {
                state.login_limiter.clear(&limiter_key);
                let _ = state.queue_tx.send(());
                (
                    StatusCode::OK,
                    [(
                        header::SET_COOKIE,
                        session_cookie(&token, SESSION_TTL.as_secs(), secure_cookies(&state)),
                    )],
                    Json(json!({"ok": true})),
                )
                    .into_response()
            }
            Err(e) => store_error("session create", e),
        },
        Err(CoreError::Config(msg)) if msg == INVALID_CURRENT_PASSWORD => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": msg, "code": "invalid_current_password"})),
        )
            .into_response(),
        Err(CoreError::Config(msg)) => {
            (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response()
        }
        Err(e) => store_error("password change", e),
    }
}

/// `POST /api/console/logout-all` — revoke every session of the operator and
/// clear the cookie.
pub(super) async fn logout_all_operator(
    State(state): State<AppState>,
    Extension(Operator(username)): Extension<Operator>,
) -> Response {
    if let Err(e) = state.sessions.delete_for(&username).await {
        return store_error("logout all", e);
    }
    let _ = state.queue_tx.send(());
    (
        StatusCode::OK,
        [(
            header::SET_COOKIE,
            session_cookie("", 0, secure_cookies(&state)),
        )],
        Json(json!({"ok": true})),
    )
        .into_response()
}

/// `GET /api/console/sessions` — the operator's live sessions by creation time
/// and current marker; tokens are never exposed.
pub(super) async fn list_sessions_operator(
    State(state): State<AppState>,
    Extension(Operator(username)): Extension<Operator>,
    headers: HeaderMap,
) -> Response {
    let token = cookie(&headers, COOKIE_NAME).unwrap_or_default();
    match application::console::list_sessions(&*state.sessions, &username, token).await {
        Ok(sessions) => {
            let rows: Vec<_> = sessions
                .into_iter()
                .map(|(created_at, current)| json!({"created_at": created_at, "current": current}))
                .collect();
            Json(json!({"sessions": rows})).into_response()
        }
        Err(e) => store_error("sessions list", e),
    }
}
