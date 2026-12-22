mod harness;
use axum::body::Body;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use futures_util::StreamExt;
use gateway::api::AppState;
use gateway::http_server::router;
use harness::console::{call, inject, login_cookie, queue_state};
use tokio::time::timeout;
use tower::ServiceExt;

/// A GET that returns status, headers and body without consuming the body —
/// a live SSE stream would hang `send()`'s `to_bytes`.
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
