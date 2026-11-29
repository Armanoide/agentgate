//! Redis adapter for the `ApprovalStore` port. The request is an ephemeral
//! ask for the operator's decision, visible to the console — same shape as a grant
//! (exact scope, native TTL) but it unlocks nothing and is never read by the
//! execution path.

use async_trait::async_trait;
use engine::config::GatewayConfig;
use engine::error::CoreError;
use engine::model::ApprovalRequest;
use engine::ports::ApprovalStore;
use engine::request::{decode_request, encode_request, request_key};
use redis::AsyncConnectionConfig;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Safety TTL on the Redis key — the key lingers long past the honest 5-minute
/// window (`expires_at` in the JSON) so expiry is judged from the payload,
/// never from the key's native TTL.
const SAFETY_TTL_SECS: u64 = 3600;

pub struct RedisApprovalStore {
    client: redis::Client,
}

impl RedisApprovalStore {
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
            .map_err(|e| CoreError::RequestStore(format!("redis connect: {e}")))
    }
}

#[async_trait]
impl ApprovalStore for RedisApprovalStore {
    async fn create(&self, request: &ApprovalRequest, ttl: Duration) -> Result<bool, CoreError> {
        let mut conn = self.connect().await?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let expires_at = now + ttl.as_secs();
        // NX: one open request per scope — a second submission is not a
        // duplicate. Nil means the key already existed; "OK" means created.
        // The EX is a safety net only; the honest expiry rides in the payload.
        let created: Option<String> = redis::cmd("SET")
            .arg(request_key(
                &request.agent,
                &request.family,
                &request.target_host,
            ))
            .arg(encode_request(request, expires_at))
            .arg("NX")
            .arg("EX")
            .arg(SAFETY_TTL_SECS)
            .query_async(&mut conn)
            .await
            .map_err(|e| CoreError::RequestStore(format!("redis SET: {e}")))?;
        Ok(created.is_some())
    }

    async fn get(
        &self,
        agent: &str,
        family: &str,
        target_host: &str,
    ) -> Result<Option<(ApprovalRequest, bool)>, CoreError> {
        let mut conn = self.connect().await?;
        let raw: Option<String> = redis::cmd("GET")
            .arg(request_key(agent, family, target_host))
            .query_async(&mut conn)
            .await
            .map_err(|e| CoreError::RequestStore(format!("redis GET: {e}")))?;
        match raw {
            None => Ok(None),
            Some(value) => {
                let (request, expires_at) = decode_request(&value)?;
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                Ok(Some((request, now >= expires_at)))
            }
        }
    }

    async fn delete(&self, agent: &str, family: &str, target_host: &str) -> Result<(), CoreError> {
        let mut conn = self.connect().await?;
        // DEL returns the number of keys removed — 0 is the idempotent case.
        redis::cmd("DEL")
            .arg(request_key(agent, family, target_host))
            .query_async::<()>(&mut conn)
            .await
            .map_err(|e| CoreError::RequestStore(format!("redis DEL: {e}")))?;
        Ok(())
    }
}

/// Factory mirroring `build_grant_store` — not wired into the binary yet.
pub fn build_approval_store(config: &GatewayConfig) -> Result<Box<dyn ApprovalStore>, CoreError> {
    Ok(Box::new(RedisApprovalStore::from_config(config)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use engine::model::Level;

    fn request() -> ApprovalRequest {
        ApprovalRequest {
            agent: "harnessA".into(),
            target_host: "machineA".into(),
            family: "docker restart".into(),
            level: Level::L3,
            command_raw: "docker restart nginx".into(),
            host_key: "".into(),
        }
    }

    #[test]
    fn builds_from_bare_host_port_without_io() {
        let toml = r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
"#;
        let cfg = GatewayConfig::from_toml(toml).expect("config must parse");
        assert!(build_approval_store(&cfg).is_ok());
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
        let err = match build_approval_store(&cfg) {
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
        let store = build_approval_store(&cfg).expect("store");
        let err = store
            .create(&request(), Duration::from_secs(60))
            .await
            .expect_err("unreachable redis must fail");
        assert!(matches!(err, CoreError::RequestStore(_)), "{err}");
    }
}
