//! Postgres adapter for the `UserStore` port and Redis adapter for the
//! `SessionStore` port. The users table is allocated at boot by
//! [`crate::migrations`] — this adapter never runs DDL. Sessions are
//! Redis-native TTL keys (`agentgate:session:<token>`), so an expired
//! session is provably gone at read time.

use application::ports::{SessionStore, UserStore};
use async_trait::async_trait;
use domain::config::{parse_host_port, GatewayConfig};
use domain::error::CoreError;
use std::collections::HashSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub struct PostgresUserStore {
    addr: String,
}

impl PostgresUserStore {
    /// `postgres_addr` is a bare host:port — construction does no I/O, it
    /// only proves the addr parses.
    pub fn from_config(config: &GatewayConfig) -> Result<Self, CoreError> {
        parse_host_port(&config.postgres_addr)?;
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

    async fn update_password(
        &self,
        username: &str,
        password_hash: &str,
    ) -> Result<bool, CoreError> {
        let client = self.connect().await?;
        let rows = client
            .execute(
                "UPDATE users SET password_hash = $2 WHERE username = $1",
                &[&username, &password_hash],
            )
            .await
            .map_err(|e| CoreError::LogStore(format!("users update {username}: {e}")))?;
        Ok(rows > 0)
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

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Session value is `username|created_unix_secs`; anything whose trailing
/// segment is not a u64 is a legacy username-only value with no timestamp.
fn parse_session(value: &str) -> (&str, Option<u64>) {
    match value.rsplit_once('|') {
        Some((username, created)) => match created.parse::<u64>() {
            Ok(created) => (username, Some(created)),
            Err(_) => (value, None),
        },
        None => (value, None),
    }
}

/// Decide the renewed TTL from the stored creation time; `None` rejects
/// (expired, too old, or nothing left to extend). The bool flags a legacy
/// value that must be rewritten with its creation timestamp.
fn renewal_plan(
    now: u64,
    created: Option<u64>,
    ttl: Duration,
    max_age: Duration,
) -> Option<(u64, bool)> {
    let (created, legacy) = match created {
        Some(created) => (created, false),
        None => (now, true),
    };
    let age = now.saturating_sub(created);
    if age >= max_age.as_secs() {
        return None;
    }
    let new_ttl = ttl.as_secs().min(max_age.as_secs() - age);
    (new_ttl > 0).then_some((new_ttl, legacy))
}

impl RedisSessionStore {
    async fn scan_session_keys(
        &self,
        conn: &mut redis::aio::MultiplexedConnection,
    ) -> Result<Vec<String>, CoreError> {
        let mut cursor: String = "0".into();
        let mut keys = HashSet::new();
        loop {
            let (next, batch): (String, Vec<String>) = redis::cmd("SCAN")
                .arg(&cursor)
                .arg("MATCH")
                .arg("agentgate:session:*")
                .arg("COUNT")
                .arg(100)
                .query_async(conn)
                .await
                .map_err(|e| CoreError::RequestStore(format!("redis SCAN: {e}")))?;
            keys.extend(batch);
            cursor = next;
            if cursor == "0" {
                break;
            }
        }
        Ok(keys.into_iter().collect())
    }

    /// Every live session as `(key, username, created)` — one SCAN + MGET pass.
    async fn session_entries(
        &self,
        conn: &mut redis::aio::MultiplexedConnection,
    ) -> Result<Vec<(String, String, Option<u64>)>, CoreError> {
        let keys = self.scan_session_keys(conn).await?;
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let values: Vec<Option<String>> = redis::cmd("MGET")
            .arg(&keys)
            .query_async(conn)
            .await
            .map_err(|e| CoreError::RequestStore(format!("redis MGET: {e}")))?;
        Ok(keys
            .into_iter()
            .zip(values)
            .filter_map(|(key, value)| {
                value.map(|value| {
                    let (username, created) = parse_session(&value);
                    (key, username.to_string(), created)
                })
            })
            .collect())
    }
}

#[async_trait]
impl SessionStore for RedisSessionStore {
    async fn create(&self, token: &str, username: &str, ttl: Duration) -> Result<(), CoreError> {
        let mut conn = self.connect().await?;
        let value = format!("{username}|{}", now_epoch_secs());
        redis::cmd("SET")
            .arg(session_key(token))
            .arg(value)
            .arg("EX")
            .arg(ttl.as_secs())
            .query_async::<()>(&mut conn)
            .await
            .map_err(|e| CoreError::RequestStore(format!("redis SET: {e}")))?;
        Ok(())
    }

    async fn get(&self, token: &str) -> Result<Option<String>, CoreError> {
        let mut conn = self.connect().await?;
        let value: Option<String> = redis::cmd("GET")
            .arg(session_key(token))
            .query_async(&mut conn)
            .await
            .map_err(|e| CoreError::RequestStore(format!("redis GET: {e}")))?;
        Ok(value.map(|v| parse_session(&v).0.to_string()))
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

    async fn renew(
        &self,
        token: &str,
        ttl: Duration,
        max_age: Duration,
    ) -> Result<Option<String>, CoreError> {
        let mut conn = self.connect().await?;
        let key = session_key(token);
        let value: Option<String> = redis::cmd("GET")
            .arg(&key)
            .query_async(&mut conn)
            .await
            .map_err(|e| CoreError::RequestStore(format!("redis GET: {e}")))?;
        let Some(value) = value else {
            return Ok(None);
        };
        let (username, created) = parse_session(&value);
        let now = now_epoch_secs();
        let Some((new_ttl, legacy)) = renewal_plan(now, created, ttl, max_age) else {
            redis::cmd("DEL")
                .arg(&key)
                .query_async::<()>(&mut conn)
                .await
                .map_err(|e| CoreError::RequestStore(format!("redis DEL: {e}")))?;
            return Ok(None);
        };
        if legacy {
            // legacy value has no creation time: stamp it once so the cap ticks
            let value = format!("{username}|{now}");
            redis::cmd("SET")
                .arg(&key)
                .arg(value)
                .arg("EX")
                .arg(new_ttl)
                .query_async::<()>(&mut conn)
                .await
                .map_err(|e| CoreError::RequestStore(format!("redis SET: {e}")))?;
        } else {
            let applied: i64 = redis::cmd("EXPIRE")
                .arg(&key)
                .arg(new_ttl)
                .query_async(&mut conn)
                .await
                .map_err(|e| CoreError::RequestStore(format!("redis EXPIRE: {e}")))?;
            if applied == 0 {
                return Ok(None);
            }
        }
        Ok(Some(username.to_string()))
    }

    async fn delete_for(&self, username: &str) -> Result<usize, CoreError> {
        let mut conn = self.connect().await?;
        let entries = self.session_entries(&mut conn).await?;
        let mut deleted = 0;
        for (key, user, _) in entries {
            if user == username {
                let removed: i64 = redis::cmd("DEL")
                    .arg(&key)
                    .query_async(&mut conn)
                    .await
                    .map_err(|e| CoreError::RequestStore(format!("redis DEL: {e}")))?;
                deleted += removed as usize;
            }
        }
        Ok(deleted)
    }

    async fn list_for(
        &self,
        username: &str,
        current_token: &str,
    ) -> Result<Vec<(u64, bool)>, CoreError> {
        let mut conn = self.connect().await?;
        let entries = self.session_entries(&mut conn).await?;
        let current_key = session_key(current_token);
        let mut rows: Vec<(u64, bool)> = entries
            .into_iter()
            .filter(|(_, user, _)| user == username)
            // legacy username-only sessions carry no timestamp
            .map(|(key, _, created)| (created.unwrap_or(0), key == current_key))
            .collect();
        rows.sort_unstable_by_key(|row| std::cmp::Reverse(row.0));
        Ok(rows)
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

    #[test]
    fn session_value_parses_current_and_legacy_shapes() {
        assert_eq!(
            parse_session("operator|1700000000"),
            ("operator", Some(1_700_000_000))
        );
        assert_eq!(parse_session("operator"), ("operator", None));
        assert_eq!(parse_session("operator|bad"), ("operator|bad", None));
        // legacy usernames that contain a pipe stay intact
        assert_eq!(parse_session("op|erator"), ("op|erator", None));
        assert_eq!(
            parse_session("op|erator|1700000000"),
            ("op|erator", Some(1_700_000_000))
        );
    }

    #[test]
    fn renewal_plan_allows_caps_and_rejects_too_old() {
        let ttl = Duration::from_secs(3600);
        let max_age = Duration::from_secs(12 * 3600);
        let now = 1_700_000_000;

        // young session slides by the full TTL
        assert_eq!(
            renewal_plan(now, Some(now - 600), ttl, max_age),
            Some((3600, false))
        );
        // near the cap, the renewal is clipped to the remaining age budget
        assert_eq!(
            renewal_plan(now, Some(now - (11 * 3600 + 30 * 60)), ttl, max_age),
            Some((1800, false))
        );
        // at or past max age → rejected
        assert_eq!(
            renewal_plan(now, Some(now - max_age.as_secs()), ttl, max_age),
            None
        );
        assert_eq!(
            renewal_plan(now, Some(now - max_age.as_secs() - 1), ttl, max_age),
            None
        );
        // zero max age always rejects
        assert_eq!(renewal_plan(now, Some(now), ttl, Duration::ZERO), None);
        // legacy value: creation stamped now, first renew uses the full TTL
        assert_eq!(renewal_plan(now, None, ttl, max_age), Some((3600, true)));
    }
}
