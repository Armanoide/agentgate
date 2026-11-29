//! Fake approval store — one open request per scope, expiry by injected clock.

use async_trait::async_trait;
use engine::error::CoreError;
use engine::model::ApprovalRequest;
use engine::ports::ApprovalStore;
use engine::request::request_key;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::clock::{Clock, SystemClock};

/// Fake `ApprovalStore`: one open request per scope, expiry by injected clock.
pub struct FakeApprovalStore {
    inner: Mutex<Vec<(String, ApprovalRequest, Instant)>>,
    clock: Arc<dyn Clock>,
}

impl Default for FakeApprovalStore {
    fn default() -> Self {
        Self::with_clock(Arc::new(SystemClock))
    }
}

impl FakeApprovalStore {
    /// Store whose expiry follows an injected clock.
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            inner: Mutex::new(Vec::new()),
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
impl ApprovalStore for FakeApprovalStore {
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
}
