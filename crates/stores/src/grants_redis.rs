//! Redis adapter for the `GrantStore` port. Keys and values follow domain's
//! storage contract (`grant_key` / `encode_grant`) — the signer will read
//! the same keys from the same Redis; the format is pinned by domain and
//! proven here. Expiry is Redis-native (`EX` on SET), so a grant that
//! survives is provably unexpired at check time.

use application::ports::GrantStore;
use async_trait::async_trait;
use domain::config::GatewayConfig;
use domain::error::CoreError;
use domain::grant::{decode_grant, encode_grant, grant_key};
use domain::model::Grant;
use redis::AsyncConnectionConfig;
use std::time::Duration;

pub struct RedisGrantStore {
    client: redis::Client,
}

impl RedisGrantStore {
    /// `redis_addr` is a bare host:port (like postgres_addr) — the redis://
    /// scheme is added here. Construction does no I/O.
    pub fn from_config(config: &GatewayConfig) -> Result<Self, CoreError> {
        redis::Client::open(domain::config::redis_url(
            &config.redis_addr,
            config.redis_password.as_deref(),
        ))
        .map(|client| Self { client })
        .map_err(|e| CoreError::Config(format!("redis addr {}: {e}", config.redis_addr)))
    }

    /// One fresh connection per op — reconnect-per-op is deliberate: a
    /// connection that outlives a Redis restart would poison every call.
    /// Bounds keep a wedged Redis from hanging the authorization path.
    async fn connect(&self) -> Result<redis::aio::MultiplexedConnection, CoreError> {
        let config = AsyncConnectionConfig::new()
            .set_connection_timeout(Some(Duration::from_secs(2)))
            .set_response_timeout(Some(Duration::from_secs(2)));
        self.client
            .get_multiplexed_async_connection_with_config(&config)
            .await
            .map_err(|e| CoreError::GrantStore(format!("redis connect: {e}")))
    }
}

#[async_trait]
impl GrantStore for RedisGrantStore {
    async fn put(&self, grant: &Grant, ttl: Duration) -> Result<(), CoreError> {
        let mut conn = self.connect().await?;
        // EX is seconds — a sub-second ttl would be rejected by redis and the
        // grant simply not land (fail-closed), which is correct for approvals.
        redis::cmd("SET")
            .arg(grant_key(&grant.agent, &grant.family, &grant.target_host))
            .arg(encode_grant(grant))
            .arg("EX")
            .arg(ttl.as_secs())
            .query_async::<()>(&mut conn)
            .await
            .map_err(|e| CoreError::GrantStore(format!("redis SET: {e}")))?;
        Ok(())
    }

    async fn check(
        &self,
        agent: &str,
        family: &str,
        target_host: &str,
    ) -> Result<Option<Duration>, CoreError> {
        let key = grant_key(agent, family, target_host);
        let mut conn = self.connect().await?;
        // PTTL alone answers every case: -2 (absent) and -1 (no TTL) are
        // not grants, 0 is about to expire — all fail-closed. The value is
        // for the signer, never re-parsed here.
        let pttl: i64 = redis::cmd("PTTL")
            .arg(&key)
            .query_async(&mut conn)
            .await
            .map_err(|e| CoreError::GrantStore(format!("redis PTTL: {e}")))?;
        if pttl <= 0 {
            return Ok(None);
        }
        Ok(Some(Duration::from_millis(pttl as u64)))
    }

    /// All live grants via SCAN of the grant-key space — GET + PTTL per key
    /// (the set is small by nature: one grant per scope). A corrupt value
    /// fails the list honestly, mirroring `decode_request` in approval.
    async fn list(&self) -> Result<Vec<(Grant, Duration)>, CoreError> {
        let mut conn = self.connect().await?;
        let mut cursor: String = "0".into();
        let mut live = Vec::new();
        loop {
            let (next, keys): (String, Vec<String>) = redis::cmd("SCAN")
                .arg(&cursor)
                .arg("MATCH")
                .arg("agentgate:grant:*")
                .arg("COUNT")
                .arg(100)
                .query_async(&mut conn)
                .await
                .map_err(|e| CoreError::GrantStore(format!("redis SCAN: {e}")))?;
            for key in keys {
                let raw: Option<String> = redis::cmd("GET")
                    .arg(&key)
                    .query_async(&mut conn)
                    .await
                    .map_err(|e| CoreError::GrantStore(format!("redis GET: {e}")))?;
                let pttl: i64 = redis::cmd("PTTL")
                    .arg(&key)
                    .query_async(&mut conn)
                    .await
                    .map_err(|e| CoreError::GrantStore(format!("redis PTTL: {e}")))?;
                // a key vanishing between SCAN and GET, or a non-positive TTL,
                // is not a grant — fail-closed like check()
                if let Some(value) = raw.filter(|_| pttl > 0) {
                    live.push((decode_grant(&value)?, Duration::from_millis(pttl as u64)));
                }
            }
            cursor = next;
            if cursor == "0" {
                break;
            }
        }
        Ok(live)
    }

    /// DEL answers 1 only for a live key — Redis has already expired the rest,
    /// so false honestly means "no grant at that scope existed".
    async fn revoke(
        &self,
        agent: &str,
        family: &str,
        target_host: &str,
    ) -> Result<bool, CoreError> {
        let mut conn = self.connect().await?;
        let deleted: i64 = redis::cmd("DEL")
            .arg(grant_key(agent, family, target_host))
            .query_async(&mut conn)
            .await
            .map_err(|e| CoreError::GrantStore(format!("redis DEL: {e}")))?;
        Ok(deleted == 1)
    }
}

/// Factory mirroring `build_creds_provider`, wired by the gateway composition root.
pub fn build_grant_store(config: &GatewayConfig) -> Result<Box<dyn GrantStore>, CoreError> {
    Ok(Box::new(RedisGrantStore::from_config(config)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(redis_password: &str) -> GatewayConfig {
        GatewayConfig::from_toml(&format!(
            "listen = \"127.0.0.1:8443\"\nbao_addr = \"https://127.0.0.1:8200\"\npostgres_addr = \"127.0.0.1:5432\"\nredis_addr = \"127.0.0.1:6379\"\nsigner_socket = \"/run/agentgate/signer.sock\"\nredis_password = \"{redis_password}\"\n"
        ))
        .expect("config must parse")
    }

    #[test]
    fn redis_password_reaches_the_client() {
        let store = RedisGrantStore::from_config(&config("p@ss:w/rd")).expect("store");
        assert_eq!(
            store
                .client
                .get_connection_info()
                .redis_settings()
                .password(),
            Some("p@ss:w/rd")
        );
        let plain = GatewayConfig::from_toml(
            "listen = \"127.0.0.1:8443\"\nbao_addr = \"https://127.0.0.1:8200\"\npostgres_addr = \"127.0.0.1:5432\"\nredis_addr = \"127.0.0.1:6379\"\nsigner_socket = \"/run/agentgate/signer.sock\"\n",
        )
        .expect("config must parse");
        let store = RedisGrantStore::from_config(&plain).expect("store");
        assert_eq!(
            store
                .client
                .get_connection_info()
                .redis_settings()
                .password(),
            None
        );
    }
}
