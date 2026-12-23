use application::ports::SessionStore;
use async_trait::async_trait;
use domain::config::GatewayConfig;
use domain::error::CoreError;
use std::collections::HashSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub struct RedisSessionStore {
    client: redis::Client,
}

impl RedisSessionStore {
    /// `redis_addr` is a bare host:port — construction does no I/O.
    pub fn from_config(config: &GatewayConfig) -> Result<Self, CoreError> {
        redis::Client::open(domain::config::redis_url(
            &config.redis_addr,
            config.redis_password.as_deref(),
        ))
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

pub(super) fn session_key(token: &str) -> String {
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
pub(super) fn parse_session(value: &str) -> (&str, Option<u64>) {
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
pub(super) fn renewal_plan(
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
