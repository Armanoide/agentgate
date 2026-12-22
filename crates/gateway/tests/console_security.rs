mod harness;
use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use gateway::http_server::router;
use harness::console::state;
use std::path::PathBuf;
use tower::ServiceExt;

#[tokio::test]
async fn security_headers_present() {
    let state = state();
    for uri in ["/", "/api/console/session"] {
        let response = router(state.clone())
            .oneshot(Request::get(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let headers = response.headers();
        let csp = headers
            .get("content-security-policy")
            .unwrap_or_else(|| panic!("{uri}: missing CSP"))
            .to_str()
            .unwrap();
        assert!(
            csp.contains("'sha256-3KvW1J6BQxH4xIdmU9vLfucy5rnLednZHdmKOI+uKPU='"),
            "{uri}: CSP must allow the inline theme script hash: {csp}"
        );
        assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
        assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
        assert_eq!(headers.get("referrer-policy").unwrap(), "no-referrer");
        assert!(
            headers.get("strict-transport-security").is_none(),
            "{uri}: HSTS must be absent over plain HTTP"
        );
    }

    let mut tls_state = state;
    tls_state.config.tls_cert = Some(PathBuf::from("/a.crt"));
    let response = router(tls_state)
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(
        response.headers().get("strict-transport-security").unwrap(),
        "max-age=31536000; includeSubDomains"
    );
}

#[tokio::test]
async fn cross_origin_post_refused() {
    let state = state();
    let post_login = |origin: Option<&'static str>, host: Option<&'static str>| {
        let state = state.clone();
        async move {
            let mut builder = Request::builder()
                .method(Method::POST)
                .uri("/api/console/login")
                .header(header::CONTENT_TYPE, "application/json");
            if let Some(origin) = origin {
                builder = builder.header(header::ORIGIN, origin);
            }
            if let Some(host) = host {
                builder = builder.header(header::HOST, host);
            }
            let request = builder
                .body(Body::from(
                    r#"{"username":"operator","password":"hunter42-pass"}"#,
                ))
                .unwrap();
            router(state).oneshot(request).await.unwrap()
        }
    };

    // mismatched origin → refused
    let response = post_login(Some("https://evil.example"), Some("localhost:8443")).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["error"], "cross-origin request refused");

    // mismatched port → refused
    let response = post_login(Some("http://localhost:8444"), Some("localhost:8443")).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // origin present but no Host and no URI authority → refused
    let response = post_login(Some("http://localhost:8443"), None).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // matching origin → reaches the handler
    let response = post_login(Some("http://localhost:8443"), Some("localhost:8443")).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // absent Origin (non-browser client) → reaches the handler
    let response = post_login(None, Some("localhost:8443")).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}
