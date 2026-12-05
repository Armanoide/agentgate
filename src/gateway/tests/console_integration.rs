//! Console HTTP flow through the real router with in-memory stores — no
//! gate, runs on every `cargo test`: session refusal, bootstrap signup,
//! closed registration, login refusal shape, cookie round trip, logout.

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use domain::config::GatewayConfig;
use gateway::api::AppState;
use gateway::http_server::router;
use memory::{
    MemoryApprovalStore, MemoryCredsProvider, MemoryGrantStore, MemoryLogStore, MemorySessionStore,
    MemorySignerClient, MemoryTargetExecutor, MemoryUserStore,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tower::ServiceExt;

fn state() -> AppState {
    let config = GatewayConfig::from_toml(
        r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
"#,
    )
    .expect("config must parse");
    AppState {
        config,
        keys: Vec::new(),
        creds: Arc::new(MemoryCredsProvider),
        targets: Arc::new(MemoryTargetExecutor),
        logs: Arc::new(MemoryLogStore::default()),
        grants: Arc::new(MemoryGrantStore::default()),
        requests: Arc::new(MemoryApprovalStore::default()),
        signer: Arc::new(MemorySignerClient),
        users: Arc::new(MemoryUserStore::default()),
        sessions: Arc::new(MemorySessionStore::default()),
    }
}

/// One request through the router; returns status, JSON body and Set-Cookie.
async fn call(
    state: &AppState,
    method: Method,
    uri: &str,
    body: Option<&str>,
    cookie: Option<&str>,
) -> (StatusCode, serde_json::Value, Option<String>) {
    let mut builder = Request::builder().method(method).uri(uri);
    if body.is_some() {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
    }
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let request = builder
        .body(Body::from(body.unwrap_or_default().to_string()))
        .unwrap();
    let response = router(state.clone()).oneshot(request).await.unwrap();
    let status = response.status();
    let set_cookie = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap_or_default().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json, Some(set_cookie))
}

/// The cookie header value carried from a successful login/signup: the raw
/// pair only — attributes belong to the browser, not to the echo header.
fn cookie_from(set_cookie: &str) -> String {
    set_cookie
        .split(';')
        .next()
        .expect("cookie pair")
        .trim()
        .to_string()
}

#[tokio::test]
async fn console_session_login_logout_cycle() {
    let state = state();

    // 1. no cookie, no console
    let (status, json, _) = call(&state, Method::GET, "/console/session", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
    assert_eq!(json["error"], "not authenticated");

    // 2. fresh instance: registration open
    let (status, json, _) = call(&state, Method::GET, "/console/bootstrap", None, None).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["open"], true);

    // 3. first signup → 201 + session cookie
    let (status, json, set_cookie) = call(
        &state,
        Method::POST,
        "/console/signup",
        Some(r#"{"username":"operator","password":"hunter42-pass"}"#),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{json}");
    assert_eq!(json["username"], "operator");
    let set_cookie = set_cookie.expect("set-cookie on signup");
    assert!(set_cookie.starts_with("agentgate_session="), "{set_cookie}");
    for attribute in ["HttpOnly", "SameSite=Lax", "Path=/", "Max-Age=3600"] {
        assert!(set_cookie.contains(attribute), "{set_cookie}");
    }
    let cookie = cookie_from(&set_cookie);

    // 4. registration closed behind the first account
    let (status, json, _) = call(
        &state,
        Method::POST,
        "/console/signup",
        Some(r#"{"username":"intruder","password":"another-pass"}"#),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
    assert_eq!(json["error"], "Registration closed");
    let (_, json, _) = call(&state, Method::GET, "/console/bootstrap", None, None).await;
    assert_eq!(json["open"], false);

    // 5. the cookie is a live session
    let (status, json, _) =
        call(&state, Method::GET, "/console/session", None, Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["username"], "operator");

    // 6. logout kills the session and clears the cookie
    let (status, json, set_cookie) =
        call(&state, Method::POST, "/console/logout", None, Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["ok"], true);
    let set_cookie = set_cookie.expect("clearing cookie on logout");
    assert!(set_cookie.contains("Max-Age=0"), "{set_cookie}");
    let (status, json, _) =
        call(&state, Method::GET, "/console/session", None, Some(&cookie)).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "session must be dead: {json}"
    );
}

#[tokio::test]
async fn console_login_refuses_generically_and_validates_the_form() {
    let state = state();
    call(
        &state,
        Method::POST,
        "/console/signup",
        Some(r#"{"username":"operator","password":"hunter42-pass"}"#),
        None,
    )
    .await;

    // wrong password and unknown user answer byte-identically
    let (wrong_status, wrong_json, _) = call(
        &state,
        Method::POST,
        "/console/login",
        Some(r#"{"username":"operator","password":"bad-pass"}"#),
        None,
    )
    .await;
    let (ghost_status, ghost_json, _) = call(
        &state,
        Method::POST,
        "/console/login",
        Some(r#"{"username":"ghost","password":"hunter42-pass"}"#),
        None,
    )
    .await;
    assert_eq!(wrong_status, StatusCode::UNAUTHORIZED);
    assert_eq!(ghost_status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong_json["error"], "Invalid username or password");
    assert_eq!(
        ghost_json, wrong_json,
        "the refusal never leaks which half failed"
    );

    // correct credentials → 200 + cookie + session
    let (status, json, set_cookie) = call(
        &state,
        Method::POST,
        "/console/login",
        Some(r#"{"username":"operator","password":"hunter42-pass"}"#),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["username"], "operator");
    let cookie = cookie_from(&set_cookie.expect("cookie on login"));
    let (status, json, _) =
        call(&state, Method::GET, "/console/session", None, Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK, "{json}");

    // signup form validation is an honest 400
    let (status, json, _) = call(
        &state,
        Method::POST,
        "/console/signup",
        Some(r#"{"username":"","password":"hunter42-pass"}"#),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");

    // a forged token is not a session
    let (status, _, _) = call(
        &state,
        Method::GET,
        "/console/session",
        None,
        Some("agentgate_session=0000000000000000000000000000000000000000000000000000000000000000"),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn static_surface_without_console_dir_answers_plain_at_root() {
    let state = state();
    // the console is baked into the image at /srv/agentgate/console — absent
    // in the test environment, `/` must answer plainly (200, never 404).
    if Path::new("/srv/agentgate/console/index.html").exists() {
        println!("SKIP: console dir present on this machine");
        return;
    }
    let request = Request::get("/").body(Body::empty()).unwrap();
    let response = router(state.clone()).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&bytes), "console unavailable");

    // static paths 404, /api/* keeps its own surface
    let request = Request::get("/assets/app.js").body(Body::empty()).unwrap();
    let response = router(state).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn session_cookie_is_secure_only_under_tls() {
    // TLS configured → the cookie carries Secure
    let mut tls_state = state();
    tls_state.config.tls_cert = Some(PathBuf::from("/a.crt"));
    let (_, _, set_cookie) = call(
        &tls_state,
        Method::POST,
        "/console/signup",
        Some(r#"{"username":"operator","password":"hunter42-pass"}"#),
        None,
    )
    .await;
    let set_cookie = set_cookie.expect("cookie under tls");
    assert!(
        set_cookie.contains("; Secure"),
        "tls must set Secure: {set_cookie}"
    );

    // plain HTTP → no Secure (a trusted LAN must keep working)
    let (_, _, set_cookie) = call(
        &state(),
        Method::POST,
        "/console/signup",
        Some(r#"{"username":"operator","password":"hunter42-pass"}"#),
        None,
    )
    .await;
    let set_cookie = set_cookie.expect("cookie over plain http");
    assert!(
        !set_cookie.contains("Secure"),
        "plain http must not set Secure: {set_cookie}"
    );
}
