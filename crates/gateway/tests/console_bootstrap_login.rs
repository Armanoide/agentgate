mod harness;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use gateway::http_server::router;
use harness::console::{call, cookie_from, state};
use std::path::{Path, PathBuf};
use tower::ServiceExt;

#[tokio::test]
async fn protected_routes_require_a_session() {
    let state = state();
    let cases: [(Method, &str, Option<&str>); 13] = [
        (Method::GET, "/api/console/queue", None),
        (Method::GET, "/api/console/grants", None),
        (Method::GET, "/api/console/history", None),
        (Method::GET, "/api/console/chain-status", None),
        (Method::GET, "/api/console/events", None),
        (Method::GET, "/api/console/health", None),
        (Method::GET, "/api/console/agents", None),
        (
            Method::POST,
            "/api/console/grants/revoke",
            Some(r#"{"agent":"agent1","family":"docker restart","target_host":"host1"}"#),
        ),
        (
            Method::POST,
            "/api/console/classify",
            Some(r#"{"command":"ls"}"#),
        ),
        (
            Method::POST,
            "/api/console/decide",
            Some(r#"{"id":"aaaa-1111","kind":"approve"}"#),
        ),
        (
            Method::POST,
            "/api/console/password",
            Some(r#"{"current_password":"hunter42-pass","new_password":"newpass123"}"#),
        ),
        (Method::POST, "/api/console/logout-all", None),
        (Method::GET, "/api/console/sessions", None),
    ];
    for (method, uri, body) in cases {
        let (status, json, _) = call(&state, method, uri, body, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri}: {json}");
        assert_eq!(json["error"], "not authenticated", "{uri}: {json}");
    }
}

#[tokio::test]
async fn console_session_login_logout_cycle() {
    let state = state();

    // 1. no cookie, no console
    let (status, json, _) = call(&state, Method::GET, "/api/console/session", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
    assert_eq!(json["error"], "not authenticated");

    // 2. fresh instance: registration open
    let (status, json, _) = call(&state, Method::GET, "/api/console/bootstrap", None, None).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["open"], true);

    // 3. first signup → 201 + session cookie
    let (status, json, set_cookie) = call(
        &state,
        Method::POST,
        "/api/console/signup",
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
        "/api/console/signup",
        Some(r#"{"username":"intruder","password":"another-pass"}"#),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
    assert_eq!(json["error"], "Registration closed");
    let (_, json, _) = call(&state, Method::GET, "/api/console/bootstrap", None, None).await;
    assert_eq!(json["open"], false);

    // 5. the cookie is a live session
    let (status, json, _) = call(
        &state,
        Method::GET,
        "/api/console/session",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["username"], "operator");

    // 6. logout kills the session and clears the cookie
    let (status, json, set_cookie) = call(
        &state,
        Method::POST,
        "/api/console/logout",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["ok"], true);
    let set_cookie = set_cookie.expect("clearing cookie on logout");
    assert!(set_cookie.contains("Max-Age=0"), "{set_cookie}");
    let (status, json, _) = call(
        &state,
        Method::GET,
        "/api/console/session",
        None,
        Some(&cookie),
    )
    .await;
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
        "/api/console/signup",
        Some(r#"{"username":"operator","password":"hunter42-pass"}"#),
        None,
    )
    .await;

    // wrong password and unknown user answer byte-identically
    let (wrong_status, wrong_json, _) = call(
        &state,
        Method::POST,
        "/api/console/login",
        Some(r#"{"username":"operator","password":"bad-pass"}"#),
        None,
    )
    .await;
    let (ghost_status, ghost_json, _) = call(
        &state,
        Method::POST,
        "/api/console/login",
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
        "/api/console/login",
        Some(r#"{"username":"operator","password":"hunter42-pass"}"#),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["username"], "operator");
    let cookie = cookie_from(&set_cookie.expect("cookie on login"));
    let (status, json, _) = call(
        &state,
        Method::GET,
        "/api/console/session",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");

    // signup form validation is an honest 400
    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/signup",
        Some(r#"{"username":"","password":"hunter42-pass"}"#),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");

    // a forged token is not a session
    let (status, _, _) = call(
        &state,
        Method::GET,
        "/api/console/session",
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
        "/api/console/signup",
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
        "/api/console/signup",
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
