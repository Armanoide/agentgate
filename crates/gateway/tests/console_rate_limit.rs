mod harness;
use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use gateway::http_server::router;
use harness::console::{call, state};
use tower::ServiceExt;

#[tokio::test]
async fn login_rate_limit_locks_after_five_failures() {
    let state = state();
    call(
        &state,
        Method::POST,
        "/api/console/signup",
        Some(r#"{"username":"operator","password":"hunter42-pass"}"#),
        None,
    )
    .await;
    for _ in 0..5 {
        let (status, json, _) = call(
            &state,
            Method::POST,
            "/api/console/login",
            Some(r#"{"username":"operator","password":"bad-pass"}"#),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
    }
    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/login",
        Some(r#"{"username":"operator","password":"hunter42-pass"}"#),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{json}");
    assert_eq!(json["error"], "too many attempts, retry later");

    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/console/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"username":"operator","password":"hunter42-pass"}"#,
        ))
        .unwrap();
    let response = router(state).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(response.headers().get("retry-after").unwrap(), "300");
}

#[tokio::test]
async fn oversized_credentials_are_refused() {
    let state = state();
    let long_password = "a".repeat(129);
    let body = serde_json::json!({"username":"operator","password":long_password}).to_string();
    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/signup",
        Some(&body),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    assert_eq!(json["error"], "password must be at most 128 characters");

    let long_username = "u".repeat(129);
    let body = serde_json::json!({"username":long_username,"password":"hunter42-pass"}).to_string();
    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/signup",
        Some(&body),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    assert_eq!(json["error"], "username must be at most 128 characters");

    let body = serde_json::json!({"username":"operator","password":long_password}).to_string();
    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/login",
        Some(&body),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
    assert_eq!(json["error"], "Invalid username or password");

    // the boundary itself is accepted
    let boundary_password = "a".repeat(128);
    let body = serde_json::json!({"username":"operator","password":boundary_password}).to_string();
    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/signup",
        Some(&body),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{json}");
}

#[tokio::test]
async fn successful_login_resets_failure_count() {
    let state = state();
    call(
        &state,
        Method::POST,
        "/api/console/signup",
        Some(r#"{"username":"operator","password":"hunter42-pass"}"#),
        None,
    )
    .await;
    for _ in 0..4 {
        let (status, json, _) = call(
            &state,
            Method::POST,
            "/api/console/login",
            Some(r#"{"username":"operator","password":"bad-pass"}"#),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
    }
    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/login",
        Some(r#"{"username":"operator","password":"hunter42-pass"}"#),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");

    for _ in 0..4 {
        let (status, json, _) = call(
            &state,
            Method::POST,
            "/api/console/login",
            Some(r#"{"username":"operator","password":"bad-pass"}"#),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
    }
}
