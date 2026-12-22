mod harness;
use application::ports::{ApprovalStore, SignerClient};
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use domain::error::CoreError;
use domain::model::{ApprovalRequest, SignatureRequest};
use gateway::api::AppState;
use gateway::http_server::router;
use harness::console::{call, inject, login_cookie, queue_state, state};
use memory::MemoryApprovalStore;
use std::sync::Arc;
use tower::ServiceExt;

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
