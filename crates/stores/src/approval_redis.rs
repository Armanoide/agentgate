//! Redis adapter for the `ApprovalStore` port. The request is an ephemeral
//! ask for the operator's decision, visible to the console — same shape as a grant
//! (exact scope, native TTL) but it unlocks nothing and is never read by the
//! execution path.

use application::ports::ApprovalStore;
use async_trait::async_trait;
use domain::config::GatewayConfig;
use domain::error::CoreError;
use domain::model::ApprovalRequest;
use domain::request::{
    decode_request, encode_request, request_id_key, request_key, SAFETY_TTL_SECS,
};
use redis::AsyncConnectionConfig;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub struct RedisApprovalStore {
    client: redis::Client,
}

impl RedisApprovalStore {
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
            .map_err(|e| CoreError::RequestStore(format!("redis connect: {e}")))
    }
}

#[async_trait]
impl ApprovalStore for RedisApprovalStore {
    async fn ping(&self) -> Result<(), CoreError> {
        let mut conn = self.connect().await?;
        redis::cmd("PING")
            .query_async::<String>(&mut conn)
            .await
            .map_err(|e| CoreError::RequestStore(format!("redis PING: {e}")))?;
        Ok(())
    }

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

    // The id→scope mapping is the CLI's by-id lookup — one key per open
    // request, deleted on resolution so an id can never approve twice.
    async fn mapping_create(
        &self,
        id: &str,
        agent: &str,
        family: &str,
        target_host: &str,
    ) -> Result<bool, CoreError> {
        let mut conn = self.connect().await?;
        let body =
            serde_json::json!({ "agent": agent, "family": family, "target_host": target_host });
        // NX: a colliding id never overwrites the live mapping of another request.
        let created: Option<String> = redis::cmd("SET")
            .arg(request_id_key(id))
            .arg(body.to_string())
            .arg("NX")
            .arg("EX")
            .arg(SAFETY_TTL_SECS)
            .query_async(&mut conn)
            .await
            .map_err(|e| CoreError::RequestStore(format!("redis SET mapping: {e}")))?;
        Ok(created.is_some())
    }

    /// All live requests via SCAN of the request-key space — one pass, GET per
    /// key (the queue is small by nature: one open ask per scope). Honest
    /// expiry comes from the payload; SAFETY_TTL only bounds key lifetime.
    async fn list(&self) -> Result<Vec<(ApprovalRequest, u64)>, CoreError> {
        let mut conn = self.connect().await?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut cursor: String = "0".into();
        let mut live = Vec::new();
        loop {
            let (next, keys): (String, Vec<String>) = redis::cmd("SCAN")
                .arg(&cursor)
                .arg("MATCH")
                // "agentgate:request:*" — the id-mapping keys ("request-id:") do not match
                .arg("agentgate:request:*")
                .arg("COUNT")
                .arg(100)
                .query_async(&mut conn)
                .await
                .map_err(|e| CoreError::RequestStore(format!("redis SCAN: {e}")))?;
            for key in keys {
                let raw: Option<String> = redis::cmd("GET")
                    .arg(&key)
                    .query_async(&mut conn)
                    .await
                    .map_err(|e| CoreError::RequestStore(format!("redis GET: {e}")))?;
                // a key vanishing between SCAN and GET is just gone, not an error
                if let Some(value) = raw {
                    let (request, expires_at) = decode_request(&value)?;
                    if now < expires_at {
                        live.push((request, expires_at));
                    }
                }
            }
            cursor = next;
            if cursor == "0" {
                break;
            }
        }
        Ok(live)
    }

    async fn mapping_get(&self, id: &str) -> Result<Option<(String, String, String)>, CoreError> {
        let mut conn = self.connect().await?;
        let raw: Option<String> = redis::cmd("GET")
            .arg(request_id_key(id))
            .query_async(&mut conn)
            .await
            .map_err(|e| CoreError::RequestStore(format!("redis GET mapping: {e}")))?;
        // a corrupt mapping reads as unknown — the caller refuses honestly
        let Ok(value) = raw
            .map(|v| serde_json::from_str::<serde_json::Value>(&v))
            .transpose()
        else {
            return Ok(None);
        };
        let Some(value) = value else { return Ok(None) };
        let scope = ["agent", "family", "target_host"].map(|field| {
            value
                .get(field)
                .and_then(|v| v.as_str())
                .map(str::to_string)
        });
        match scope {
            [Some(agent), Some(family), Some(host)] => Ok(Some((agent, family, host))),
            _ => Ok(None),
        }
    }

    async fn mapping_delete(&self, id: &str) -> Result<(), CoreError> {
        let mut conn = self.connect().await?;
        redis::cmd("DEL")
            .arg(request_id_key(id))
            .query_async::<()>(&mut conn)
            .await
            .map_err(|e| CoreError::RequestStore(format!("redis DEL mapping: {e}")))?;
        Ok(())
    }
}

/// Factory mirroring `build_grant_store`, wired by the gateway composition root.
pub fn build_approval_store(config: &GatewayConfig) -> Result<Box<dyn ApprovalStore>, CoreError> {
    Ok(Box::new(RedisApprovalStore::from_config(config)?))
}
