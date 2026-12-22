//! Postgres adapter for the `UserStore` port and Redis adapter for the
//! `SessionStore` port. The users table is allocated at boot by
//! [`crate::migrations`] — this adapter never runs DDL. Sessions are
//! Redis-native TTL keys (`agentgate:session:<token>`), so an expired
//! session is provably gone at read time.

use application::ports::{SessionStore, UserStore};
use domain::config::GatewayConfig;
use domain::error::CoreError;

mod postgres;
mod redis;
#[cfg(test)]
mod tests;

pub use postgres::PostgresUserStore;
pub use redis::RedisSessionStore;

/// Factories mirroring `build_log_store` / `build_grant_store`.
pub fn build_user_store(config: &GatewayConfig) -> Result<Box<dyn UserStore>, CoreError> {
    Ok(Box::new(PostgresUserStore::from_config(config)?))
}

pub fn build_session_store(config: &GatewayConfig) -> Result<Box<dyn SessionStore>, CoreError> {
    Ok(Box::new(RedisSessionStore::from_config(config)?))
}
