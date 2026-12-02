//! Memory grant store — in-memory, expiry by injected clock.

use application::ports::GrantStore;
use async_trait::async_trait;
use domain::error::CoreError;
use domain::grant::matches;
use domain::model::Grant;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::clock::{Clock, SystemClock};

/// Memory `GrantStore`: grants held in memory, expiry judged by an injected clock.
pub struct MemoryGrantStore {
    inner: Mutex<Vec<(Grant, Instant)>>,
    clock: Arc<dyn Clock>,
}

impl Default for MemoryGrantStore {
    fn default() -> Self {
        Self::with_clock(Arc::new(SystemClock))
    }
}

impl MemoryGrantStore {
    /// Store whose expiry follows an injected clock.
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            inner: Mutex::new(Vec::new()),
            clock,
        }
    }
}

#[async_trait]
impl GrantStore for MemoryGrantStore {
    async fn put(&self, grant: &Grant, ttl: Duration) -> Result<(), CoreError> {
        let mut inner = self.inner.lock().unwrap();
        // Last write wins on the same scope, mirroring Redis SET semantics.
        inner.retain(|(stored, _)| {
            !matches(stored, &grant.agent, &grant.family, &grant.target_host)
        });
        inner.push((grant.clone(), self.clock.now() + ttl));
        Ok(())
    }

    async fn check(
        &self,
        agent: &str,
        family: &str,
        target_host: &str,
    ) -> Result<Option<Duration>, CoreError> {
        let inner = self.inner.lock().unwrap();
        let now = self.clock.now();
        Ok(inner
            .iter()
            .find(|(stored, _)| matches(stored, agent, family, target_host))
            .and_then(|(_, deadline)| deadline.checked_duration_since(now))
            // Zero remaining is expired — Redis drops the key at its deadline.
            .filter(|remaining| !remaining.is_zero()))
    }
}
