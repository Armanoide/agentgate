//! Console HTTP flow through the real router with in-memory stores — no
//! gate, runs on every `cargo test`: session refusal, bootstrap signup,
//! closed registration, login refusal shape, cookie round trip, logout.

use application::ports::{ApprovalStore, LogStore, SignerClient};
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use domain::config::GatewayConfig;
use domain::error::CoreError;
use domain::model::{
    ApprovalRequest, CommandRecord, CommandStatus, DecisionOutcome, DecisionRecord, Grant, Level,
    SignatureRequest,
};
use futures_util::StreamExt;
use gateway::api::AppState;
use gateway::http_server::router;
use memory::{
    MemoryApprovalStore, MemoryClock, MemoryCredsProvider, MemoryGrantStore, MemoryLogStore,
    MemorySessionStore, MemorySignerClient, MemoryTargetExecutor, MemoryUserStore,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::time::timeout;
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
        queue_tx: tokio::sync::broadcast::channel(16).0,
        login_limiter: Arc::new(Default::default()),
        chain_cache: Arc::new(Default::default()),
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

/// A GET that returns status, headers and body without consuming the body —
/// a live SSE stream would hang `call()`'s to_bytes.
async fn call_stream(
    state: &AppState,
    uri: &str,
    cookie: Option<&str>,
) -> (StatusCode, HeaderMap, Body) {
    let mut builder = Request::get(uri);
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let response = router(state.clone())
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    (status, headers, response.into_body())
}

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

/// State with host1 pinned and a controllable clock on the approval store —
/// approve/deny need the pin, expiry tests need the clock; the log store is
/// returned concrete so tests can read the journal back.
fn queue_state() -> (
    AppState,
    Arc<MemoryApprovalStore>,
    Arc<MemoryClock>,
    Arc<MemoryLogStore>,
) {
    let config = GatewayConfig::from_toml(
        r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"

[[hosts]]
host = "host1"
host_key = "ssh-ed25519 AAAA_PINNED host1"
"#,
    )
    .expect("config must parse");
    let clock = Arc::new(MemoryClock::default());
    let requests = Arc::new(MemoryApprovalStore::with_clock(clock.clone()));
    let logs = Arc::new(MemoryLogStore::default());
    let state = AppState {
        config,
        keys: Vec::new(),
        creds: Arc::new(MemoryCredsProvider),
        targets: Arc::new(MemoryTargetExecutor),
        logs: logs.clone(),
        grants: Arc::new(MemoryGrantStore::default()),
        requests: requests.clone(),
        signer: Arc::new(MemorySignerClient),
        users: Arc::new(MemoryUserStore::default()),
        sessions: Arc::new(MemorySessionStore::default()),
        queue_tx: tokio::sync::broadcast::channel(16).0,
        login_limiter: Arc::new(Default::default()),
        chain_cache: Arc::new(Default::default()),
    };
    (state, requests, clock, logs)
}

/// Open request + its id mapping, exactly as `open_pending` does.
async fn inject(
    requests: &MemoryApprovalStore,
    id: &str,
    ttl: std::time::Duration,
) -> ApprovalRequest {
    let request = ApprovalRequest {
        id: Some(id.into()),
        agent: "agent1".into(),
        target_host: "host1".into(),
        family: "docker restart".into(),
        level: domain::model::Level::LDanger,
        command_raw: "docker restart nginx".into(),
        host_key: "ssh-ed25519 AAAA_PINNED host1".into(),
        created_at: Some(1_700_000_000),
    };
    assert!(requests.create(&request, ttl).await.expect("create"));
    assert!(requests
        .mapping_create(id, "agent1", "docker restart", "host1")
        .await
        .expect("mapping"));
    request
}

/// Signup and return the session cookie pair.
async fn login_cookie(state: &AppState) -> String {
    let (_, _, set_cookie) = call(
        state,
        Method::POST,
        "/api/console/signup",
        Some(r#"{"username":"operator","password":"hunter42-pass"}"#),
        None,
    )
    .await;
    cookie_from(&set_cookie.expect("cookie on signup"))
}

#[tokio::test]
async fn queue_lists_pending_and_approve_closes_it() {
    let (state, requests, _, _) = queue_state();
    let cookie = login_cookie(&state).await;
    inject(&requests, "aaaa-1111", std::time::Duration::from_secs(300)).await;

    let (status, json, _) = call(
        &state,
        Method::GET,
        "/api/console/queue",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let rows = json["requests"].as_array().expect("array");
    assert_eq!(rows.len(), 1, "{json}");
    assert_eq!(rows[0]["id"], "aaaa-1111");
    assert_eq!(rows[0]["command_raw"], "docker restart nginx");
    assert_eq!(rows[0]["created_at"], 1_700_000_000);

    // approve → granted, the request is gone, a second approve is refused
    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/decide",
        Some(r#"{"id":"aaaa-1111","kind":"approve"}"#),
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["statut"], "granted");
    let (_, json, _) = call(
        &state,
        Method::GET,
        "/api/console/queue",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(json["requests"].as_array().expect("array").len(), 0);
    let (_, json, _) = call(
        &state,
        Method::POST,
        "/api/console/decide",
        Some(r#"{"id":"aaaa-1111","kind":"approve"}"#),
        Some(&cookie),
    )
    .await;
    assert_eq!(json["statut"], "refused", "{json}");
}

#[tokio::test]
async fn deny_with_reason_journals_and_closes_the_request() {
    let (state, requests, _, logs) = queue_state();
    let cookie = login_cookie(&state).await;
    inject(&requests, "bbbb-2222", std::time::Duration::from_secs(300)).await;

    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/decide",
        Some(r#"{"id":"bbbb-2222","kind":"deny","reason":"not today"}"#),
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["statut"], "denied");
    assert_eq!(json["raison"], "not today");

    // the decision is journaled under the session's operator
    let decisions = logs.decisions();
    assert_eq!(decisions.len(), 1, "decision journaled");
    assert_eq!(decisions[0].decided_by, "operator");

    let (_, json, _) = call(
        &state,
        Method::GET,
        "/api/console/queue",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(json["requests"].as_array().expect("array").len(), 0);
}

#[tokio::test]
async fn expired_request_leaves_the_queue() {
    let (state, requests, clock, _) = queue_state();
    let cookie = login_cookie(&state).await;
    inject(&requests, "cccc-3333", std::time::Duration::from_secs(60)).await;

    clock.advance(std::time::Duration::from_secs(61));
    let (status, json, _) = call(
        &state,
        Method::GET,
        "/api/console/queue",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["requests"].as_array().expect("array").len(), 0);
}

#[tokio::test]
async fn events_open_with_a_snapshot_frame() {
    let (state, requests, _, _) = queue_state();
    let cookie = login_cookie(&state).await;
    inject(&requests, "ffff-6666", std::time::Duration::from_secs(300)).await;

    let (status, headers, body) = call_stream(&state, "/api/console/events", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get(header::CONTENT_TYPE).expect("content-type"),
        "text/event-stream"
    );
    let mut frames = body.into_data_stream();
    let frame = timeout(std::time::Duration::from_millis(500), frames.next())
        .await
        .expect("snapshot frame on connect")
        .expect("stream open")
        .expect("no stream error");
    assert!(String::from_utf8_lossy(&frame).contains("ffff-6666"));
}

#[tokio::test]
async fn events_push_a_frame_when_a_decision_closes_the_request() {
    let (state, requests, _, _) = queue_state();
    let cookie = login_cookie(&state).await;
    inject(&requests, "eeee-5555", std::time::Duration::from_secs(300)).await;

    let (_, _, body) = call_stream(&state, "/api/console/events", Some(&cookie)).await;
    let mut frames = body.into_data_stream();
    let frame = timeout(std::time::Duration::from_millis(500), frames.next())
        .await
        .expect("initial frame")
        .expect("stream open")
        .expect("no stream error");
    assert!(String::from_utf8_lossy(&frame).contains("eeee-5555"));

    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/decide",
        Some(r#"{"id":"eeee-5555","kind":"approve"}"#),
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");

    let frame = timeout(std::time::Duration::from_millis(500), frames.next())
        .await
        .expect("pushed frame after decide")
        .expect("stream open")
        .expect("no stream error");
    assert!(
        !String::from_utf8_lossy(&frame).contains("eeee-5555"),
        "closed request must leave the frame"
    );
}

#[tokio::test]
async fn events_stream_closes_when_the_session_dies() {
    let (state, _, _, _) = queue_state();
    let cookie = login_cookie(&state).await;
    let (status, _, body) = call_stream(&state, "/api/console/events", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);

    call(
        &state,
        Method::POST,
        "/api/console/logout",
        None,
        Some(&cookie),
    )
    .await;
    // the stream must end shortly after logout — draining completes, never hangs
    let drained = timeout(
        std::time::Duration::from_secs(1),
        axum::body::to_bytes(body, usize::MAX),
    )
    .await;
    assert!(drained.is_ok(), "stream must close after logout, not hang");
}

#[tokio::test]
async fn health_returns_real_fields() {
    let (state, requests, _, _) = queue_state();
    let cookie = login_cookie(&state).await;
    inject(&requests, "gggg-7777", std::time::Duration::from_secs(300)).await;

    let (status, json, _) = call(
        &state,
        Method::GET,
        "/api/console/health",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    // same crate as the handler — cargo injects the version at build time
    assert_eq!(json["version"], env!("CARGO_PKG_VERSION"));
    let uptime = json["uptime_sec"].as_u64().expect("numeric uptime");
    assert!(uptime < 3600, "fresh test process: {uptime}");
    assert_eq!(json["queue_depth"], 1, "{json}");
    for dep in ["postgres", "valkey", "signer", "openbao"] {
        assert_eq!(json["dependencies"][dep], "ok", "{dep}: {json}");
    }
}

struct FailingSigner;

#[async_trait]
impl SignerClient for FailingSigner {
    async fn sign(&self, _request: &SignatureRequest) -> Result<Vec<u8>, CoreError> {
        Err(CoreError::Signer("signer down".into()))
    }

    async fn ping(&self) -> Result<(), CoreError> {
        Err(CoreError::Signer("signer down".into()))
    }
}

struct ListFails(Arc<MemoryApprovalStore>);

#[async_trait]
impl ApprovalStore for ListFails {
    async fn create(
        &self,
        request: &ApprovalRequest,
        ttl: std::time::Duration,
    ) -> Result<bool, CoreError> {
        self.0.create(request, ttl).await
    }

    async fn get(
        &self,
        agent: &str,
        family: &str,
        target_host: &str,
    ) -> Result<Option<(ApprovalRequest, bool)>, CoreError> {
        self.0.get(agent, family, target_host).await
    }

    async fn delete(&self, agent: &str, family: &str, target_host: &str) -> Result<(), CoreError> {
        self.0.delete(agent, family, target_host).await
    }

    async fn mapping_create(
        &self,
        id: &str,
        agent: &str,
        family: &str,
        target_host: &str,
    ) -> Result<bool, CoreError> {
        self.0.mapping_create(id, agent, family, target_host).await
    }

    async fn mapping_get(&self, id: &str) -> Result<Option<(String, String, String)>, CoreError> {
        self.0.mapping_get(id).await
    }

    async fn list(&self) -> Result<Vec<(ApprovalRequest, u64)>, CoreError> {
        Err(CoreError::RequestStore("list down".into()))
    }

    async fn mapping_delete(&self, id: &str) -> Result<(), CoreError> {
        self.0.mapping_delete(id).await
    }
}

#[tokio::test]
async fn healthz_is_unauthenticated_liveness() {
    let state = state();
    let response = router(state)
        .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let headers = response.headers();
    assert!(
        headers
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("default-src 'self'")),
        "CSP header missing"
    );
    assert_eq!(
        headers
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .unwrap()
            .to_str()
            .unwrap(),
        "nosniff"
    );
    assert_eq!(
        headers
            .get(header::X_FRAME_OPTIONS)
            .unwrap()
            .to_str()
            .unwrap(),
        "DENY"
    );
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json, serde_json::json!({"status": "ok"}));
}

#[tokio::test]
async fn health_reports_failing_dependency_without_leaking_details() {
    let state = AppState {
        signer: Arc::new(FailingSigner),
        ..state()
    };
    let cookie = login_cookie(&state).await;
    let (status, json, _) = call(
        &state,
        Method::GET,
        "/api/console/health",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["dependencies"]["signer"], "error", "{json}");
    for dep in ["postgres", "valkey", "openbao"] {
        assert_eq!(json["dependencies"][dep], "ok", "{dep}: {json}");
    }
    assert!(!json.to_string().contains("signer down"), "{json}");
}

#[tokio::test]
async fn health_returns_200_with_null_queue_depth_when_list_fails() {
    let (state, requests, _, _) = queue_state();
    let state = AppState {
        requests: Arc::new(ListFails(requests)),
        ..state
    };
    let cookie = login_cookie(&state).await;
    let (status, json, _) = call(
        &state,
        Method::GET,
        "/api/console/health",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert!(json["queue_depth"].is_null(), "{json}");
    for dep in ["postgres", "valkey", "signer", "openbao"] {
        assert_eq!(json["dependencies"][dep], "ok", "{dep}: {json}");
    }
    assert!(!json.to_string().contains("list down"), "{json}");
}

/// State with two registered agents for the `/agents` inventory tests.
fn state_with_agents() -> AppState {
    let config = GatewayConfig::from_toml(
        r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"

[[agents]]
name = "agent1"
public_key = "ssh-ed25519 AAAA_FAKE_KEY_SUFFIXED agent1"
allowed_hosts = ["host1"]
allowed_families = ["df"]

[[agents]]
name = "agent2"
public_key = "ssh-ed25519 AAAA_FAKE_KEY_SUFFIXED agent2"
allowed_hosts = ["host1"]
allowed_families = ["df"]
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
        queue_tx: tokio::sync::broadcast::channel(16).0,
        login_limiter: Arc::new(Default::default()),
        chain_cache: Arc::new(Default::default()),
    }
}

#[tokio::test]
async fn agents_list_is_honest() {
    let state = state_with_agents();
    let cookie = login_cookie(&state).await;
    let (status, json, _) = call(
        &state,
        Method::GET,
        "/api/console/agents",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let agents = json["agents"].as_array().expect("agents array");
    assert_eq!(agents.len(), 2, "{json}");
    assert_eq!(agents[0]["name"], "agent1");
    assert_eq!(agents[0]["allowed_families"], serde_json::json!(["df"]));
    assert_eq!(agents[1]["name"], "agent2");
    // the wire carries public material only — private keys never leave config
    let raw = json.to_string();
    for leak in ["private_key", "secret"] {
        assert!(!raw.contains(leak), "{leak} leaked: {raw}");
    }
}

#[tokio::test]
async fn classify_returns_level_and_family() {
    let state = state();
    let cookie = login_cookie(&state).await;

    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/classify",
        Some(r#"{"command":"ls"}"#),
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["level"], "LSafe");
    assert_eq!(json["family"], "ls");

    // writes match no known-read entry — fail closed, but the dry-run still answers
    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/classify",
        Some(r#"{"command":"rm -rf /"}"#),
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["level"], "LDanger");

    // subcommand verbs report the two-word family
    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/classify",
        Some(r#"{"command":"docker ps"}"#),
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["level"], "LSafe");
    assert_eq!(json["family"], "docker ps");
}

#[tokio::test]
async fn grants_list_and_revoke_flow() {
    let (state, _, _, _) = queue_state();
    let cookie = login_cookie(&state).await;
    let grant = |agent: &str| Grant {
        agent: agent.into(),
        family: "docker restart".into(),
        target_host: "host1".into(),
    };
    state
        .grants
        .put(&grant("agent1"), std::time::Duration::from_secs(300))
        .await
        .expect("put");
    state
        .grants
        .put(&grant("agent2"), std::time::Duration::from_secs(300))
        .await
        .expect("put");

    let (status, json, _) = call(
        &state,
        Method::GET,
        "/api/console/grants",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let rows = json["grants"].as_array().expect("array");
    assert_eq!(rows.len(), 2, "{json}");
    assert_eq!(rows[0]["agent"], "agent1", "insertion order");
    assert!(rows[0]["remaining_sec"].as_u64().expect("ttl") > 0);

    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/grants/revoke",
        Some(r#"{"agent":"agent1","family":"docker restart","target_host":"host1"}"#),
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["revoked"], true);

    let (_, json, _) = call(
        &state,
        Method::GET,
        "/api/console/grants",
        None,
        Some(&cookie),
    )
    .await;
    let rows = json["grants"].as_array().expect("array");
    assert_eq!(rows.len(), 1, "revoked grant leaves the list: {json}");
    assert_eq!(rows[0]["agent"], "agent2");

    // a second revoke, then an unknown scope — both honest 404s
    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/grants/revoke",
        Some(r#"{"agent":"agent1","family":"docker restart","target_host":"host1"}"#),
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{json}");
    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/grants/revoke",
        Some(r#"{"agent":"ghost","family":"no family","target_host":"nowhere"}"#),
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{json}");
}

#[tokio::test]
async fn history_returns_timeline_and_chain_ok() {
    let (state, _, _, logs) = queue_state();
    let cookie = login_cookie(&state).await;
    logs.append_command(&CommandRecord {
        ts: std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
        agent: "agent1".into(),
        target_host: "host1".into(),
        level: Level::LSafe,
        family: "ls".into(),
        command_raw: "ls /etc".into(),
        status: CommandStatus::Executed,
        exit_code: Some(0),
        decision_id: None,
    })
    .await
    .expect("append command");
    logs.append_decision(&DecisionRecord {
        ts: std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_060),
        agent: "agent1".into(),
        target_host: "host1".into(),
        family: "docker restart".into(),
        level: Level::LDanger,
        outcome: DecisionOutcome::Approved,
        decided_by: "operator".into(),
        reason: Some("ok".into()),
        grant_ttl: Some(std::time::Duration::from_secs(300)),
    })
    .await
    .expect("append decision");

    let (status, json, _) = call(
        &state,
        Method::GET,
        "/api/console/history",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let rows = json["entries"].as_array().expect("array");
    assert_eq!(rows.len(), 2, "{json}");
    // newest first: the later decision leads, carrying its own fields
    assert_eq!(rows[0]["kind"], "decision", "{json}");
    assert_eq!(rows[0]["ts"], 1_700_000_060);
    assert_eq!(rows[0]["decided_by"], "operator");
    assert_eq!(rows[1]["kind"], "command", "{json}");
    assert_eq!(rows[1]["ts"], 1_700_000_000);
    assert_eq!(rows[1]["command_raw"], "ls /etc");
    assert_eq!(rows[1]["status"], "executed");
    assert_eq!(json["total"], 2, "{json}");
    assert_eq!(json["limit"], 50, "{json}");
    assert_eq!(json["offset"], 0, "{json}");

    let (status, json, _) = call(
        &state,
        Method::GET,
        "/api/console/chain-status",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["commands"]["status"], "ok", "{json}");
    assert_eq!(json["commands"]["count"], 1);
    assert_eq!(json["decisions"]["status"], "ok", "{json}");
    assert_eq!(json["decisions"]["count"], 1);
}

#[tokio::test]
async fn history_paginates_and_validates_params() {
    let (state, _, _, logs) = queue_state();
    let cookie = login_cookie(&state).await;
    let at = |s: u64| std::time::UNIX_EPOCH + std::time::Duration::from_secs(s);
    logs.append_command(&CommandRecord {
        ts: at(1_700_000_000),
        agent: "agent1".into(),
        target_host: "host1".into(),
        level: Level::LSafe,
        family: "ls".into(),
        command_raw: "ls /etc".into(),
        status: CommandStatus::Executed,
        exit_code: Some(0),
        decision_id: None,
    })
    .await
    .expect("append command");
    logs.append_decision(&DecisionRecord {
        ts: at(1_700_000_030),
        agent: "agent1".into(),
        target_host: "host1".into(),
        family: "docker restart".into(),
        level: Level::LDanger,
        outcome: DecisionOutcome::Approved,
        decided_by: "operator".into(),
        reason: Some("ok".into()),
        grant_ttl: Some(std::time::Duration::from_secs(300)),
    })
    .await
    .expect("append decision");
    logs.append_command(&CommandRecord {
        ts: at(1_700_000_060),
        agent: "agent1".into(),
        target_host: "host1".into(),
        level: Level::LDanger,
        family: "docker restart".into(),
        command_raw: "docker restart nginx".into(),
        status: CommandStatus::Executed,
        exit_code: Some(0),
        decision_id: None,
    })
    .await
    .expect("append command");

    let (status, json, _) = call(
        &state,
        Method::GET,
        "/api/console/history?limit=2&offset=1",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["total"], 3, "{json}");
    assert_eq!(json["limit"], 2, "{json}");
    assert_eq!(json["offset"], 1, "{json}");
    let rows = json["entries"].as_array().expect("array");
    assert_eq!(rows.len(), 2, "{json}");
    // newest first, page starts at the second entry
    assert_eq!(rows[0]["kind"], "decision", "{json}");
    assert_eq!(rows[0]["ts"], 1_700_000_030);
    assert_eq!(rows[1]["kind"], "command", "{json}");
    assert_eq!(rows[1]["ts"], 1_700_000_000);

    for (query, expected_error) in [
        ("limit=0", "limit must be a valid integer between 1 and 200"),
        (
            "limit=201",
            "limit must be a valid integer between 1 and 200",
        ),
        ("offset=abc", "offset must be a valid non-negative integer"),
    ] {
        let (status, json, _) = call(
            &state,
            Method::GET,
            &format!("/api/console/history?{query}"),
            None,
            Some(&cookie),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {json}");
        assert_eq!(json["error"], expected_error, "{query}: {json}");
    }
}

#[tokio::test]
async fn history_filters_by_agent_pattern_level_and_time() {
    let (state, _, _, logs) = queue_state();
    let cookie = login_cookie(&state).await;
    let at = |s: u64| std::time::UNIX_EPOCH + std::time::Duration::from_secs(s);
    logs.append_command(&CommandRecord {
        ts: at(1_700_000_000),
        agent: "agent1".into(),
        target_host: "host1".into(),
        level: Level::LSafe,
        family: "ls".into(),
        command_raw: "ls /etc".into(),
        status: CommandStatus::Executed,
        exit_code: Some(0),
        decision_id: None,
    })
    .await
    .expect("append command");
    logs.append_decision(&DecisionRecord {
        ts: at(1_700_000_030),
        agent: "agent1".into(),
        target_host: "host1".into(),
        family: "docker restart".into(),
        level: Level::LDanger,
        outcome: DecisionOutcome::Approved,
        decided_by: "operator".into(),
        reason: Some("ok".into()),
        grant_ttl: Some(std::time::Duration::from_secs(300)),
    })
    .await
    .expect("append decision");
    logs.append_command(&CommandRecord {
        ts: at(1_700_000_060),
        agent: "agent2".into(),
        target_host: "host2".into(),
        level: Level::LDanger,
        family: "docker restart".into(),
        command_raw: "docker restart nginx".into(),
        status: CommandStatus::Executed,
        exit_code: Some(0),
        decision_id: None,
    })
    .await
    .expect("append command");

    let cases = [
        ("agent=agent1", 2u64, vec!["decision", "command"]),
        ("agent=agent2", 1, vec!["command"]),
        ("pattern=docker", 1, vec!["command"]),
        ("level=LDanger", 2, vec!["command", "decision"]),
        ("from=1700000050&to=1700000100", 1, vec!["command"]),
        ("from=1700000050", 1, vec!["command"]),
    ];
    for (query, expected_total, expected_kinds) in cases {
        let (status, json, _) = call(
            &state,
            Method::GET,
            &format!("/api/console/history?{query}"),
            None,
            Some(&cookie),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{query}: {json}");
        assert_eq!(json["total"], expected_total, "{query}: {json}");
        let kinds: Vec<&str> = json["entries"]
            .as_array()
            .expect("array")
            .iter()
            .map(|row| row["kind"].as_str().expect("kind"))
            .collect();
        assert_eq!(kinds, expected_kinds, "{query}: {json}");
    }

    for (query, expected_error) in [
        ("level=bad", "level must be LSafe, LReview or LDanger"),
        ("from=abc", "from must be a non-negative integer"),
        ("to=-1", "to must be a non-negative integer"),
        ("from=18446744073709551615", "from out of range"),
    ] {
        let (status, json, _) = call(
            &state,
            Method::GET,
            &format!("/api/console/history?{query}"),
            None,
            Some(&cookie),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {json}");
        assert_eq!(json["error"], expected_error, "{query}: {json}");
    }
}

#[tokio::test]
async fn chain_status_caches_and_invalidates_on_decide() {
    let (state, requests, _, logs) = queue_state();
    let cookie = login_cookie(&state).await;

    let (status, json, _) = call(
        &state,
        Method::GET,
        "/api/console/chain-status",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["commands"]["count"], 0, "{json}");

    // direct store write bypasses the gateway — the cache holds for its TTL
    logs.append_command(&CommandRecord {
        ts: std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
        agent: "agent1".into(),
        target_host: "host1".into(),
        level: Level::LSafe,
        family: "ls".into(),
        command_raw: "ls /etc".into(),
        status: CommandStatus::Executed,
        exit_code: Some(0),
        decision_id: None,
    })
    .await
    .expect("append command");
    let (_, json, _) = call(
        &state,
        Method::GET,
        "/api/console/chain-status",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(json["commands"]["count"], 0, "still cached: {json}");

    // a gateway journal write invalidates the cache
    inject(&requests, "hhhh-8888", std::time::Duration::from_secs(300)).await;
    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/decide",
        Some(r#"{"id":"hhhh-8888","kind":"deny","reason":"no"}"#),
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["statut"], "denied", "{json}");

    let (_, json, _) = call(
        &state,
        Method::GET,
        "/api/console/chain-status",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(json["commands"]["count"], 1, "{json}");
    assert_eq!(json["decisions"]["count"], 1, "{json}");
    assert_eq!(json["commands"]["status"], "ok", "{json}");
    assert_eq!(json["decisions"]["status"], "ok", "{json}");
}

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
async fn session_slides_on_use_and_caps_at_max_age() {
    let mut state = state();
    let clock = Arc::new(MemoryClock::default());
    state.sessions = Arc::new(MemorySessionStore::with_clock(clock.clone()));
    let cookie = login_cookie(&state).await;

    // an authenticated request 50 min in renews the 1 h TTL and refreshes the cookie
    clock.advance(std::time::Duration::from_secs(50 * 60));
    let (status, _, set_cookie) = call(
        &state,
        Method::GET,
        "/api/console/queue",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let refreshed = set_cookie.expect("refreshed cookie header");
    assert!(refreshed.contains("Max-Age=3600"), "{refreshed}");
    assert!(refreshed.contains(&cookie), "{refreshed}");

    // 100 min after login: past the original 1 h deadline, still valid
    clock.advance(std::time::Duration::from_secs(50 * 60));
    let (status, json, _) = call(
        &state,
        Method::GET,
        "/api/console/session",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    // authenticated use at 100 min slides the deadline to 160 min
    let (status, json, _) = call(
        &state,
        Method::GET,
        "/api/console/queue",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");

    // keep using the console every 50 min: renewal holds until the 12 h cap
    for _ in 0..12 {
        clock.advance(std::time::Duration::from_secs(50 * 60));
        let (status, json, _) = call(
            &state,
            Method::GET,
            "/api/console/queue",
            None,
            Some(&cookie),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
    }
    // t = 700 min: the last renewal was capped at login + 12 h (720 min)
    clock.advance(std::time::Duration::from_secs(50 * 60));
    let (status, json, _) = call(
        &state,
        Method::GET,
        "/api/console/queue",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "past the 12 h absolute cap: {json}"
    );
}

#[tokio::test]
async fn change_password_rotates_hash_and_revokes_other_sessions() {
    let state = state();
    let current = login_cookie(&state).await;
    let (_, _, set_cookie) = call(
        &state,
        Method::POST,
        "/api/console/login",
        Some(r#"{"username":"operator","password":"hunter42-pass"}"#),
        None,
    )
    .await;
    let other = cookie_from(&set_cookie.expect("login cookie"));

    // wrong current password → 400
    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/password",
        Some(r#"{"current_password":"wrong-pass","new_password":"newpass123"}"#),
        Some(&current),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    assert_eq!(json["error"], "Invalid current password");
    assert_eq!(json["code"], "invalid_current_password");

    // too-short new password → 400
    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/password",
        Some(r#"{"current_password":"hunter42-pass","new_password":"short"}"#),
        Some(&current),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");

    // valid change → 200 + a brand-new session token
    let (status, json, set_cookie) = call(
        &state,
        Method::POST,
        "/api/console/password",
        Some(r#"{"current_password":"hunter42-pass","new_password":"newpass123"}"#),
        Some(&current),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["ok"], true);
    let set_cookie = set_cookie.expect("fresh cookie after password change");
    assert!(set_cookie.contains("Max-Age=3600"), "{set_cookie}");
    let fresh = cookie_from(&set_cookie);
    assert_ne!(fresh, current, "password change must mint a new token");

    // old and other sessions are revoked; the new token is the live session
    for stale in [&current, &other] {
        let (status, _, _) = call(
            &state,
            Method::GET,
            "/api/console/session",
            None,
            Some(stale),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{stale} must be revoked");
    }
    let (status, _, _) = call(
        &state,
        Method::GET,
        "/api/console/session",
        None,
        Some(&fresh),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "fresh session must be valid");

    // old password refused, new password works
    let (status, _, _) = call(
        &state,
        Method::POST,
        "/api/console/login",
        Some(r#"{"username":"operator","password":"hunter42-pass"}"#),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = call(
        &state,
        Method::POST,
        "/api/console/login",
        Some(r#"{"username":"operator","password":"newpass123"}"#),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn logout_all_revokes_every_session() {
    let state = state();
    let current = login_cookie(&state).await;
    let (_, _, set_cookie) = call(
        &state,
        Method::POST,
        "/api/console/login",
        Some(r#"{"username":"operator","password":"hunter42-pass"}"#),
        None,
    )
    .await;
    let other = cookie_from(&set_cookie.expect("login cookie"));

    let (status, json, set_cookie) = call(
        &state,
        Method::POST,
        "/api/console/logout-all",
        None,
        Some(&current),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["ok"], true);
    let set_cookie = set_cookie.expect("clearing cookie on logout-all");
    assert!(set_cookie.contains("Max-Age=0"), "{set_cookie}");

    for cookie in [&current, &other] {
        let (status, _, _) = call(
            &state,
            Method::GET,
            "/api/console/session",
            None,
            Some(cookie),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{cookie}");
    }
    let (status, _, _) = call(
        &state,
        Method::GET,
        "/api/console/queue",
        None,
        Some(&current),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn sessions_list_flags_current_without_exposing_tokens() {
    let state = state();
    // current session is the OLDER one; the newer login must be flagged false
    let current = login_cookie(&state).await;
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (_, _, set_cookie) = call(
        &state,
        Method::POST,
        "/api/console/login",
        Some(r#"{"username":"operator","password":"hunter42-pass"}"#),
        None,
    )
    .await;
    let _other = cookie_from(&set_cookie.expect("login cookie"));

    let (status, json, _) = call(
        &state,
        Method::GET,
        "/api/console/sessions",
        None,
        Some(&current),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let rows = json["sessions"].as_array().expect("array");
    assert_eq!(rows.len(), 2, "{json}");
    assert_eq!(
        rows.iter().filter(|r| r["current"] == true).count(),
        1,
        "{json}"
    );
    let newest = rows[0]["created_at"].as_u64().unwrap();
    let oldest = rows[1]["created_at"].as_u64().unwrap();
    assert!(newest > oldest, "newest first: {json}");
    assert_eq!(
        rows[0]["current"], false,
        "newer login is not current: {json}"
    );
    assert_eq!(
        rows[1]["current"], true,
        "older current session is flagged: {json}"
    );
    for row in rows {
        assert!(row["created_at"].is_u64(), "{row}");
        assert_eq!(
            row.as_object().unwrap().len(),
            2,
            "only created_at and current: {row}"
        );
    }
    let token = current.split_once('=').unwrap().1;
    assert!(!json.to_string().contains(token), "token leaked: {json}");
}

#[tokio::test]
async fn password_change_is_throttled_after_five_failures() {
    let state = state();
    let current = login_cookie(&state).await;
    for _ in 0..5 {
        let (status, json, _) = call(
            &state,
            Method::POST,
            "/api/console/password",
            Some(r#"{"current_password":"wrong-pass","new_password":"newpass123"}"#),
            Some(&current),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    }
    let (status, json, _) = call(
        &state,
        Method::POST,
        "/api/console/password",
        Some(r#"{"current_password":"wrong-pass","new_password":"newpass123"}"#),
        Some(&current),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{json}");
    assert_eq!(json["error"], "too many attempts, retry later");
    // even the right password is locked out for the window
    let (status, _, _) = call(
        &state,
        Method::POST,
        "/api/console/password",
        Some(r#"{"current_password":"hunter42-pass","new_password":"newpass123"}"#),
        Some(&current),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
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
