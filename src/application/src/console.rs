//! Console operator accounts: bootstrap policy, argon2id passwords,
//! short-TTL sessions. The first account is the operator — registration
//! closes behind it, forever.

use crate::ports::{SessionStore, UserStore};
use argon2::password_hash::{phc::PasswordHash, PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};
use domain::error::CoreError;
use rand_core::{OsRng, RngCore};
use std::time::Duration;

/// Wire-identical refusal for unknown user and wrong password — the login
/// answer never distinguishes the two (no username enumeration). Single source:
/// the gateway handler answers 401 with this exact string, never a copy.
pub const INVALID_CREDENTIALS: &str = "Invalid username or password";

/// Fixed argon2id hash verified against unknown users so a miss costs the same
/// time as a mismatch — the response never leaks whether the username exists.
/// Never re-hashed at runtime; a placeholder, not anyone's real password.
const UNKNOWN_USER_HASH: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$kL7RyRZkofQ8zDJ4K1A7Yw$2TocIYL0c2e5my/y28uXFNFKJP0J3S/j9wMLiAN6TE8";

/// Session lifetime handed to login and signup.
pub const SESSION_TTL: Duration = Duration::from_secs(3600);

/// Outcome of the bootstrap attempt — `AlreadyRegistered` is not an error,
/// registration is simply closed.
#[derive(Debug, PartialEq, Eq)]
pub enum BootstrapOutcome {
    Created,
    AlreadyRegistered,
}

/// argon2id, random 16-byte salt (the crate generates it) — the PHC string
/// embeds algorithm, params and salt, so verification needs nothing else.
pub fn hash_password(password: &str) -> Result<String, CoreError> {
    let hash = Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::default())
        .hash_password(password.as_bytes())
        .map_err(|e| CoreError::Config(format!("password hash: {e}")))?;
    Ok(hash.to_string())
}

pub fn verify_password(hash: &str, password: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// First-account-only registration. Validation failures are `Config` errors
/// (the console answers 400); a populated store closes registration.
pub async fn bootstrap_signup(
    users: &dyn UserStore,
    username: &str,
    password: &str,
) -> Result<BootstrapOutcome, CoreError> {
    if username.is_empty() {
        return Err(CoreError::Config("username must not be empty".into()));
    }
    if password.len() < 8 {
        return Err(CoreError::Config(
            "password must be at least 8 characters".into(),
        ));
    }
    let hash = hash_password(password)?;
    if !users.create_if_empty(username, &hash).await? {
        return Ok(BootstrapOutcome::AlreadyRegistered);
    }
    Ok(BootstrapOutcome::Created)
}

/// Mint a 64-hex-char session token and register it with its TTL.
pub async fn create_session(
    sessions: &dyn SessionStore,
    username: &str,
    ttl: Duration,
) -> Result<String, CoreError> {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    sessions.create(&token, username, ttl).await?;
    Ok(token)
}

/// Login: verify against the stored hash, then open a session. Unknown user
/// and wrong password return the same `Config(INVALID_CREDENTIALS)`; only
/// store failures surface as their own variants.
pub async fn login(
    users: &dyn UserStore,
    sessions: &dyn SessionStore,
    username: &str,
    password: &str,
) -> Result<String, CoreError> {
    let stored = users.get_by_username(username).await?;
    // constant-shape refusal: an unknown user is verified against a fixed dummy
    // hash, so the miss costs the same argon2 work as a mismatch — no timing leak
    let hash = stored.as_deref().unwrap_or(UNKNOWN_USER_HASH);
    if !verify_password(hash, password) {
        return Err(CoreError::Config(INVALID_CREDENTIALS.into()));
    }
    create_session(sessions, username, SESSION_TTL).await
}

/// The username behind a live session token — None on absent, expired or a
/// store failure (fail-closed: no session, no console).
pub async fn valid_session(sessions: &dyn SessionStore, token: &str) -> Option<String> {
    sessions.get(token).await.ok().flatten()
}

#[cfg(test)]
mod tests {
    //! The timing equalizer must parse — an unparseable dummy would silently
    //! short-circuit the unknown-user path to an instant refusal.
    use super::*;
    use argon2::password_hash::phc::PasswordHash;

    #[test]
    fn unknown_user_hash_parses() {
        assert!(PasswordHash::new(UNKNOWN_USER_HASH).is_ok());
    }
}
