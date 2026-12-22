//! Session cookie, CSRF guard and the fail-closed session middleware.

use crate::api::shared::AppState;
use application::console::{renew_session, valid_session, SESSION_TTL};
use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Json, Response},
};
use serde_json::json;

pub(super) const COOKIE_NAME: &str = "agentgate_session";

fn same_authority(origin: &str, host: &str) -> bool {
    let authority = origin
        .split_once("://")
        .map(|(_, a)| a)
        .unwrap_or(origin)
        .trim();
    authority.eq_ignore_ascii_case(host.trim())
}

/// CSRF guard for cookie-authenticated console POSTs: a browser-sent Origin
/// must match Host (or the HTTP/2 `:authority`); requests without Origin
/// (non-browser clients) pass.
pub(super) async fn require_same_origin(req: Request, next: Next) -> Response {
    if req.method() == Method::POST {
        if let Some(origin) = req.headers().get(header::ORIGIN) {
            let origin = origin.to_str().unwrap_or_default();
            let host = req
                .headers()
                .get(header::HOST)
                .and_then(|h| h.to_str().ok())
                .or_else(|| req.uri().authority().map(|a| a.as_str()));
            if !host.is_some_and(|h| same_authority(origin, h)) {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({"error": "cross-origin request refused"})),
                )
                    .into_response();
            }
        }
    }
    next.run(req).await
}

/// The authenticated operator, inserted into request extensions by
/// [`require_session`].
#[derive(Clone)]
pub(super) struct Operator(pub(super) String);

/// The session cookie — HttpOnly so no script can read it, SameSite=Lax as
/// the CSRF stance for a same-origin SPA, Secure only over TLS (plain HTTP on
/// a trusted LAN is legal and must keep working).
pub(super) fn session_cookie(token: &str, max_age: u64, secure: bool) -> String {
    let mut cookie =
        format!("{COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}");
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

/// The cookie `Secure` flag: on only when TLS is configured.
pub(super) fn secure_cookies(state: &AppState) -> bool {
    state.config.tls_cert.is_some()
}

pub(super) fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .map(str::trim)
        .find_map(|c| c.strip_prefix(&format!("{name}=")))
        .filter(|v| !v.is_empty())
}

pub(super) fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": "not authenticated"})),
    )
        .into_response()
}

/// The username behind a live session cookie, None otherwise — read-only
/// check (no renewal), fail-closed like `/session`.
pub(super) async fn authenticated_username(
    state: &AppState,
    headers: &HeaderMap,
) -> Option<String> {
    let token = cookie(headers, COOKIE_NAME)?;
    valid_session(&*state.sessions, token).await
}

/// Fail-closed session guard for the protected console routes: renews the
/// session on authenticated use and refreshes the cookie's Max-Age.
pub(super) async fn require_session(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let Some(token) = cookie(req.headers(), COOKIE_NAME).map(str::to_string) else {
        return unauthorized();
    };
    let Some(username) = renew_session(&*state.sessions, &token).await else {
        return unauthorized();
    };
    req.extensions_mut().insert(Operator(username));
    let mut response = next.run(req).await;
    // handlers that mint or clear the cookie answer with their own Set-Cookie
    if !response.headers().contains_key(header::SET_COOKIE) {
        let refreshed = session_cookie(&token, SESSION_TTL.as_secs(), secure_cookies(&state));
        if let Ok(value) = HeaderValue::from_str(&refreshed) {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::same_authority;

    #[test]
    fn origin_authority_matches_host() {
        assert!(same_authority("http://localhost:8443", "localhost:8443"));
        assert!(same_authority("https://LOCALHOST:8443", "localhost:8443"));
        assert!(same_authority("localhost:8443", "localhost:8443"));
        assert!(!same_authority("http://localhost:8443", "localhost:8444"));
        assert!(!same_authority("https://evil.example", "localhost:8443"));
    }
}
