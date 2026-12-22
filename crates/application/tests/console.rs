//! Console use-cases against the in-memory stores: bootstrap policy,
//! argon2 round-trip, login refusal shape, session expiry.

use application::console::{
    bootstrap_signup, create_session, hash_password, login, valid_session, verify_password,
    BootstrapOutcome, INVALID_CREDENTIALS, SESSION_TTL,
};
use application::ports::{SessionStore, UserStore};
use domain::error::CoreError;
use memory::{MemoryClock, MemorySessionStore, MemoryUserStore};
use std::sync::Arc;
use std::time::Duration;

#[test]
fn hash_is_argon2id_with_a_fresh_salt_per_call() {
    let first = hash_password("hunter42-pass").expect("hash");
    let second = hash_password("hunter42-pass").expect("hash");
    assert!(first.starts_with("$argon2id$"), "{first}");
    assert_ne!(first, second, "salt must be random per hash");
    assert!(verify_password(&first, "hunter42-pass"));
    assert!(!verify_password(&first, "wrong-pass"));
    assert!(!verify_password("not-a-phc-string", "hunter42-pass"));
}

#[tokio::test]
async fn first_signup_creates_the_operator_and_closes_registration() {
    let users = MemoryUserStore::default();
    assert_eq!(users.count().await.unwrap(), 0);

    let outcome = bootstrap_signup(&users, "operator", "hunter42-pass")
        .await
        .expect("first signup must succeed");
    assert_eq!(outcome, BootstrapOutcome::Created);
    assert_eq!(users.count().await.unwrap(), 1);

    let stored = users
        .get_by_username("operator")
        .await
        .unwrap()
        .expect("stored");
    assert!(
        stored.starts_with("$argon2id$"),
        "hash, never plaintext: {stored}"
    );

    // registration is closed behind the first account — any second attempt
    let second = bootstrap_signup(&users, "intruder", "another-pass")
        .await
        .expect("closed is not an error");
    assert_eq!(second, BootstrapOutcome::AlreadyRegistered);
    assert_eq!(users.count().await.unwrap(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_bootstrap_lands_exactly_one_account() {
    // four bootstraps race the empty table — atomic create_if_empty lets one win
    let users = Arc::new(MemoryUserStore::default());
    let attempts: Vec<_> = (0..4)
        .map(|i| {
            let users = users.clone();
            tokio::spawn(async move {
                bootstrap_signup(&*users, &format!("operator{i}"), "hunter42-pass").await
            })
        })
        .collect();

    let mut created = 0;
    for handle in attempts {
        match handle.await.expect("bootstrap task must not panic") {
            Ok(BootstrapOutcome::Created) => created += 1,
            Ok(BootstrapOutcome::AlreadyRegistered) => {}
            Err(e) => panic!("closed registration is not an error: {e}"),
        }
    }
    assert_eq!(created, 1, "exactly one bootstrap wins the empty table");
    assert_eq!(users.count().await.unwrap(), 1);
}

#[tokio::test]
async fn signup_validates_before_touching_the_store() {
    let users = MemoryUserStore::default();
    let empty_name = bootstrap_signup(&users, "", "hunter42-pass")
        .await
        .expect_err("empty username must fail");
    assert!(matches!(empty_name, CoreError::Config(_)), "{empty_name}");

    let short = bootstrap_signup(&users, "operator", "short")
        .await
        .expect_err("8-char floor must fail");
    assert!(matches!(short, CoreError::Config(_)), "{short}");
    let pipe = bootstrap_signup(&users, "op|erator", "hunter42-pass")
        .await
        .expect_err("pipe in username must fail");
    assert!(
        matches!(pipe, CoreError::Config(ref msg) if msg.contains('|')),
        "{pipe}"
    );
    assert_eq!(users.count().await.unwrap(), 0, "nothing stored on refusal");
}

#[tokio::test]
async fn login_wrong_password_and_unknown_user_answer_identically() {
    let users = MemoryUserStore::default();
    let sessions = MemorySessionStore::default();
    bootstrap_signup(&users, "operator", "hunter42-pass")
        .await
        .expect("signup");

    let token = login(&users, &sessions, "operator", "hunter42-pass")
        .await
        .expect("correct credentials open a session");
    assert_eq!(token.len(), 64, "32 random bytes as hex");
    assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(
        valid_session(&sessions, &token).await.as_deref(),
        Some("operator")
    );

    let wrong = login(&users, &sessions, "operator", "bad-pass")
        .await
        .expect_err("wrong password must be refused");
    let unknown = login(&users, &sessions, "ghost", "hunter42-pass")
        .await
        .expect_err("unknown user must be refused");
    // the refusal never distinguishes the two — no username enumeration
    for err in [&wrong, &unknown] {
        assert!(
            matches!(err, CoreError::Config(msg) if msg == INVALID_CREDENTIALS),
            "{err}"
        );
    }

    // the token from a failed login opens nothing
    assert!(valid_session(&sessions, "deadbeef").await.is_none());
}

#[tokio::test]
async fn session_expires_and_valid_session_goes_silent() {
    let clock = Arc::new(MemoryClock::default());
    let sessions = MemorySessionStore::with_clock(clock.clone());

    let token = create_session(&sessions, "operator", Duration::from_secs(60))
        .await
        .expect("session created");
    assert_eq!(
        valid_session(&sessions, &token).await.as_deref(),
        Some("operator")
    );

    clock.advance(Duration::from_secs(61));
    assert_eq!(
        valid_session(&sessions, &token).await,
        None,
        "expired is gone"
    );

    // logout deletes; a deleted token answers like an expired one
    let live = create_session(&sessions, "operator", SESSION_TTL)
        .await
        .expect("session");
    sessions.delete(&live).await.expect("logout");
    assert_eq!(valid_session(&sessions, &live).await, None);
    // idempotent delete
    sessions.delete(&live).await.expect("second logout");
}
