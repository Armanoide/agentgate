//! Postgres adapter for the `UserStore` port and Redis adapter for the
//! `SessionStore` port. The users table is allocated at boot by
//! [`crate::migrations`] — this adapter never runs DDL. Sessions are
//! Redis-native TTL keys (`agentgate:session:<token>`), so an expired
//! session is provably gone at read time.

use application::ports::{SessionStore, UserStore};
use async_trait::async_trait;
use domain::config::GatewayConfig;
use domain::error::CoreError;
use std::time::Duration;
use uuid::Uuid;

pub struct PostgresUserStore {
    addr: String,
}

impl PostgresUserStore {
    /// `postgres_addr` is a bare host:port — construction does no I/O, it
    /// only proves the addr parses.
    pub fn from_config(config: &GatewayConfig) -> Result<Self, CoreError> {
        let bad = || CoreError::Config(format!("postgres addr: {}", config.postgres_addr));
        let (_host, port) = config.postgres_addr.rsplit_once(':').ok_or_else(bad)?;
        port.parse::<u16>().map_err(|e| {
            CoreError::Config(format!("postgres addr {}: {e}", config.postgres_addr))
        })?;
        Ok(Self {
            addr: config.postgres_addr.clone(),
        })
    }

    async fn connect(&self) -> Result<tokio_postgres::Client, CoreError> {
        crate::connect(&self.addr).await
    }
}

#[async_trait]
impl UserStore for PostgresUserStore {
    async fn count(&self) -> Result<usize, CoreError> {
        let client = self.connect().await?;
        let count: i64 = client
            .query_one("SELECT COUNT(*) FROM users", &[])
            .await
            .map_err(|e| CoreError::LogStore(format!("users count: {e}")))?
            .get(0);
        Ok(count as usize)
    }

    async fn create(&self, username: &str, password_hash: &str) -> Result<(), CoreError> {
        let client = self.connect().await?;
        // id is minted here, not in SQL — same as the journal rows.
        client
            .execute(
                "INSERT INTO users (id, username, password_hash) VALUES ($1, $2, $3)",
                &[&Uuid::new_v4(), &username, &password_hash],
            )
            .await
            .map_err(|e| CoreError::LogStore(format!("users create {username}: {e}")))?;
        Ok(())
    }

    async fn create_if_empty(
        &self,
        username: &str,
        password_hash: &str,
    ) -> Result<bool, CoreError> {
        let mut client = self.connect().await?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| CoreError::LogStore(format!("users create_if_empty begin: {e}")))?;
        // READ COMMITTED lets two racing bootstraps each snapshot an empty
        // table and both insert — the xact advisory lock serializes them here.
        tx.query_one(
            "SELECT pg_advisory_xact_lock(hashtext('agentgate_users_bootstrap'))",
            &[],
        )
        .await
        .map_err(|e| CoreError::LogStore(format!("users bootstrap lock: {e}")))?;
        // the insert is skipped unless the table is empty — rowcount says who won.
        let rows = tx
            .execute(
                "INSERT INTO users (id, username, password_hash) \
                 SELECT $1, $2, $3 WHERE NOT EXISTS (SELECT 1 FROM users)",
                &[&Uuid::new_v4(), &username, &password_hash],
            )
            .await
            .map_err(|e| CoreError::LogStore(format!("users create_if_empty {username}: {e}")))?;
        tx.commit()
            .await
            .map_err(|e| CoreError::LogStore(format!("users create_if_empty commit: {e}")))?;
        Ok(rows > 0)
    }

    async fn get_by_username(&self, username: &str) -> Result<Option<String>, CoreError> {
        let client = self.connect().await?;
        let row = client
            .query_opt(
                "SELECT password_hash FROM users WHERE username = $1",
                &[&username],
            )
            .await
            .map_err(|e| CoreError::LogStore(format!("users read {username}: {e}")))?;
        Ok(row.map(|r| r.get(0)))
    }
}

pub struct RedisSessionStore {
    client: redis::Client,
}

impl RedisSessionStore {
    /// `redis_addr` is a bare host:port — construction does no I/O.
    pub fn from_config(config: &GatewayConfig) -> Result<Self, CoreError> {
        redis::Client::open(format!("redis://{}", config.redis_addr))
            .map(|client| Self { client })
            .map_err(|e| CoreError::Config(format!("redis addr {}: {e}", config.redis_addr)))
    }

    /// One fresh connection per op — same reconnect-per-op rationale as
    /// [`crate::grants_redis`].
    async fn connect(&self) -> Result<redis::aio::MultiplexedConnection, CoreError> {
        let config = redis::AsyncConnectionConfig::new()
            .set_connection_timeout(Some(Duration::from_secs(2)))
            .set_response_timeout(Some(Duration::from_secs(2)));
        let conn = self
            .client
            .get_multiplexed_async_connection_with_config(&config)
            .await
            .map_err(|e| CoreError::RequestStore(format!("redis connect: {e}")))?;
        Ok(conn)
    }
}

fn session_key(token: &str) -> String {
    format!("agentgate:session:{token}")
}

#[async_trait]
impl SessionStore for RedisSessionStore {
    async fn create(&self, token: &str, username: &str, ttl: Duration) -> Result<(), CoreError> {
        let mut conn = self.connect().await?;
        redis::cmd("SET")
            .arg(session_key(token))
            .arg(username)
            .arg("EX")
            .arg(ttl.as_secs())
            .query_async::<()>(&mut conn)
            .await
            .map_err(|e| CoreError::RequestStore(format!("redis SET: {e}")))?;
        Ok(())
    }

    async fn get(&self, token: &str) -> Result<Option<String>, CoreError> {
        let mut conn = self.connect().await?;
        redis::cmd("GET")
            .arg(session_key(token))
            .query_async(&mut conn)
            .await
            .map_err(|e| CoreError::RequestStore(format!("redis GET: {e}")))
    }

    async fn delete(&self, token: &str) -> Result<(), CoreError> {
        let mut conn = self.connect().await?;
        redis::cmd("DEL")
            .arg(session_key(token))
            .query_async::<()>(&mut conn)
            .await
            .map_err(|e| CoreError::RequestStore(format!("redis DEL: {e}")))?;
        Ok(())
    }
}

/// Factories mirroring `build_log_store` / `build_grant_store`.
pub fn build_user_store(config: &GatewayConfig) -> Result<Box<dyn UserStore>, CoreError> {
    Ok(Box::new(PostgresUserStore::from_config(config)?))
}

pub fn build_session_store(config: &GatewayConfig) -> Result<Box<dyn SessionStore>, CoreError> {
    Ok(Box::new(RedisSessionStore::from_config(config)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(pg: &str, redis: &str) -> GatewayConfig {
        GatewayConfig::from_toml(&format!(
            r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "{pg}"
redis_addr = "{redis}"
signer_socket = "/run/agentgate/signer.sock"
"#
        ))
        .expect("config must parse")
    }

    #[test]
    fn stores_build_from_bare_host_port_without_io() {
        let cfg = config("127.0.0.1:5432", "127.0.0.1:6379");
        assert!(build_user_store(&cfg).is_ok());
        assert!(build_session_store(&cfg).is_ok());
    }

    #[tokio::test]
    async fn unreachable_redis_session_store_fails_fast() {
        let cfg = config("127.0.0.1:5432", "127.0.0.1:1");
        let store = build_session_store(&cfg).expect("store");
        let err = store
            .create("t", "op", Duration::from_secs(60))
            .await
            .expect_err("unreachable redis must fail");
        assert!(matches!(err, CoreError::RequestStore(_)), "{err}");
    }

    #[test]
    fn session_key_is_namespaced() {
        assert_eq!(session_key("abc"), "agentgate:session:abc");
    }
}
