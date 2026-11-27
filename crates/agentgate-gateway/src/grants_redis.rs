//! Redis adapter for the `GrantStore` port. Keys and values follow core's
//! storage contract (`grant_key` / `encode_grant`) — the signer will read
//! the same keys from the same Redis; the format is pinned by core and
//! proven here. Expiry is Redis-native (`EX` on SET), so a grant that
//! survives is provably unexpired at check time.

use agentgate_core::config::GatewayConfig;
use agentgate_core::error::CoreError;
use agentgate_core::grant::{encode_grant, grant_key};
use agentgate_core::model::Grant;
use agentgate_core::ports::GrantStore;
use async_trait::async_trait;
use redis::AsyncConnectionConfig;
use std::time::Duration;

pub struct RedisGrantStore {
    client: redis::Client,
}

impl RedisGrantStore {
    /// `redis_addr` is a bare host:port (like postgres_addr) — the redis://
    /// scheme is added here. Construction does no I/O.
    pub fn from_config(config: &GatewayConfig) -> Result<Self, CoreError> {
        redis::Client::open(format!("redis://{}", config.redis_addr))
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
}

/// Factory mirroring `build_creds_provider` — not wired into the binary yet.
pub fn build_grant_store(config: &GatewayConfig) -> Result<Box<dyn GrantStore>, CoreError> {
    Ok(Box::new(RedisGrantStore::from_config(config)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_from_bare_host_port_without_io() {
        let toml = r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
"#;
        let cfg = GatewayConfig::from_toml(toml).expect("config must parse");
        // construction is lazy — no redis needs to be listening here
        assert!(build_grant_store(&cfg).is_ok());
    }

    #[test]
    fn unparseable_addr_is_a_config_error() {
        let cfg = GatewayConfig::from_toml(
            r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "[:::bad]"
signer_socket = "/run/agentgate/signer.sock"
"#,
        )
        .expect("config must parse");
        let err = match build_grant_store(&cfg) {
            Ok(_) => panic!("bad addr must not construct"),
            Err(e) => e,
        };
        assert!(matches!(err, CoreError::Config(_)), "{err}");
    }

    #[tokio::test]
    async fn unreachable_redis_fails_fast() {
        let toml = r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:1"
signer_socket = "/run/agentgate/signer.sock"
"#;
        let cfg = GatewayConfig::from_toml(toml).expect("config must parse");
        let store = build_grant_store(&cfg).expect("store");
        let grant = Grant {
            agent: "opencode".into(),
            family: "docker restart".into(),
            target_host: "node1".into(),
        };
        let err = store
            .put(&grant, Duration::from_secs(60))
            .await
            .expect_err("unreachable redis must fail");
        assert!(matches!(err, CoreError::GrantStore(_)), "{err}");
    }
}
