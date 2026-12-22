#![allow(dead_code)]

use axum::body::{Body, Bytes};
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use gateway::api::AppState;
use gateway::http_server::router;
use ssh_key::{HashAlg, PrivateKey};
use std::time::{SystemTime, UNIX_EPOCH};
use tower::ServiceExt;

pub(crate) mod command;
pub(crate) mod console;
pub(crate) mod decision;
pub(crate) mod logs;
pub(crate) mod openbao;
pub(crate) mod prod_like;

pub(crate) fn sign_ns(key: &PrivateKey, body: &[u8], namespace: &str) -> String {
    let sig = key.sign(namespace, HashAlg::Sha256, body).expect("sign");
    BASE64.encode(sig.to_pem(ssh_key::LineEnding::LF).expect("pem"))
}

pub(crate) fn current_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub(crate) fn base_toml(postgres_addr: &str) -> String {
    format!(
        r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "{postgres_addr}"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
"#
    )
}

pub(crate) async fn send(
    state: &AppState,
    method: Method,
    uri: &str,
    body: Option<&str>,
    headers: &[(&str, &str)],
) -> (StatusCode, HeaderMap, Bytes) {
    let mut builder = Request::builder().method(method).uri(uri);
    if body.is_some() {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
    }
    for &(name, value) in headers {
        builder = builder.header(name, value);
    }
    let request = builder
        .body(Body::from(body.unwrap_or_default().to_string()))
        .unwrap();
    let response = router(state.clone()).oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, headers, bytes)
}
