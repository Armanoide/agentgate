//! Memory approval store — one open request per scope, expiry by injected clock.

use application::ports::ApprovalStore;
use async_trait::async_trait;
use domain::error::CoreError;
use domain::model::ApprovalRequest;
use domain::request::request_key;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::clock::{Clock, SystemClock};

/// Memory `ApprovalStore`: one open request per scope, expiry by injected clock.
pub struct MemoryApprovalStore {
    inner: Mutex<Vec<(String, ApprovalRequest, Instant)>>,
    /// id → (agent, family, target_host) — the by-id lookup, in memory.
    mapping: Mutex<HashMap<String, (String, String, String)>>,
    clock: Arc<dyn Clock>,
}

impl Default for MemoryApprovalStore {
    fn default() -> Self {
        Self::with_clock(Arc::new(SystemClock))
    }
}

impl MemoryApprovalStore {
    /// Store whose expiry follows an injected clock.
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            inner: Mutex::new(Vec::new()),
            mapping: Mutex::new(HashMap::new()),
            clock,
        }
    }

    /// Live (unexpired) requests (test accessor).
    pub fn requests(&self) -> Vec<ApprovalRequest> {
        let now = self.clock.now();
        self.inner
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, _, deadline)| *deadline > now)
            .map(|(_, request, _)| request.clone())
            .collect()
    }
}

#[async_trait]
impl ApprovalStore for MemoryApprovalStore {
    async fn create(&self, request: &ApprovalRequest, ttl: Duration) -> Result<bool, CoreError> {
        let key = request_key(&request.agent, &request.family, &request.target_host);
        let now = self.clock.now();
        let mut inner = self.inner.lock().unwrap();
        if inner.iter().any(|(existing, _, _)| existing == &key) {
            return Ok(false);
        }
        inner.push((key, request.clone(), now + ttl));
        Ok(true)
    }

    async fn get(
        &self,
        agent: &str,
        family: &str,
        target_host: &str,
    ) -> Result<Option<(ApprovalRequest, bool)>, CoreError> {
        let key = request_key(agent, family, target_host);
        let now = self.clock.now();
        // no prune on read — the caller sees a stale request, not a gap
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .iter()
            .find(|(existing, _, _)| existing == &key)
            .map(|(_, request, deadline)| (request.clone(), now >= *deadline)))
    }

    async fn delete(&self, agent: &str, family: &str, target_host: &str) -> Result<(), CoreError> {
        let key = request_key(agent, family, target_host);
        self.inner
            .lock()
            .unwrap()
            .retain(|(existing, _, _)| existing != &key);
        Ok(())
    }

    async fn mapping_create(
        &self,
        id: &str,
        agent: &str,
        family: &str,
        target_host: &str,
    ) -> Result<bool, CoreError> {
        // insert-if-absent: a colliding id is reported, never overwritten
        let mut mapping = self.mapping.lock().unwrap();
        if mapping.contains_key(id) {
            return Ok(false);
        }
        mapping.insert(
            id.to_string(),
            (
                agent.to_string(),
                family.to_string(),
                target_host.to_string(),
            ),
        );
        Ok(true)
    }

    async fn mapping_get(&self, id: &str) -> Result<Option<(String, String, String)>, CoreError> {
        Ok(self.mapping.lock().unwrap().get(id).cloned())
    }

    async fn mapping_delete(&self, id: &str) -> Result<(), CoreError> {
        // remove — idempotent, deleting an unknown id succeeds
        self.mapping.lock().unwrap().remove(id);
        Ok(())
    }
}
