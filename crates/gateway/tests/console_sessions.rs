mod harness;
use axum::http::{Method, StatusCode};
use harness::console::{call, cookie_from, login_cookie, state};
use memory::{MemoryClock, MemorySessionStore};
use std::sync::Arc;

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
