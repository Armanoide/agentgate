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

    async fn list(&self) -> Result<Vec<(Grant, Duration)>, CoreError> {
        let inner = self.inner.lock().unwrap();
        let now = self.clock.now();
        // expired entries are filtered here — never listed, exactly as Redis
        // would have dropped the key at its deadline
        Ok(inner
            .iter()
            .filter_map(|(grant, deadline)| {
                deadline
                    .checked_duration_since(now)
                    .filter(|remaining| !remaining.is_zero())
                    .map(|remaining| (grant.clone(), remaining))
            })
            .collect())
    }

    async fn revoke(
        &self,
        agent: &str,
        family: &str,
        target_host: &str,
    ) -> Result<bool, CoreError> {
        let mut inner = self.inner.lock().unwrap();
        let before = inner.len();
        inner.retain(|(stored, _)| !matches(stored, agent, family, target_host));
        Ok(inner.len() < before)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::MemoryClock;

    fn grant(agent: &str) -> Grant {
        Grant {
            agent: agent.into(),
            family: "docker restart".into(),
            target_host: "host1".into(),
        }
    }

    #[tokio::test]
    async fn list_returns_only_unexpired_with_remaining() {
        let clock = Arc::new(MemoryClock::default());
        let store = MemoryGrantStore::with_clock(clock.clone());
        store
            .put(&grant("soon"), Duration::from_secs(60))
            .await
            .unwrap();
        store
            .put(&grant("live"), Duration::from_secs(600))
            .await
            .unwrap();

        clock.advance(Duration::from_secs(61));
        let live = store.list().await.unwrap();

        assert_eq!(live.len(), 1, "the expired grant is not listed");
        let (listed, remaining) = &live[0];
        assert_eq!(listed.agent, "live");
        assert_eq!(*remaining, Duration::from_secs(539));
    }

    #[tokio::test]
    async fn revoke_deletes_exact_scope_and_reports_existence() {
        let store = MemoryGrantStore::default();
        store
            .put(&grant("agent1"), Duration::from_secs(300))
            .await
            .unwrap();
        // same agent + family, different host — never touched by a host1 scope
        let other_host = Grant {
            target_host: "host2".into(),
            ..grant("agent1")
        };
        store
            .put(&other_host, Duration::from_secs(300))
            .await
            .unwrap();
        assert!(store
            .revoke("agent1", "docker restart", "host1")
            .await
            .unwrap());
        assert!(
            !store
                .revoke("agent1", "docker restart", "host1")
                .await
                .unwrap(),
            "a second revoke reports nothing existed"
        );

        // another scope survives an unrelated revoke
        store
            .put(&grant("agent2"), Duration::from_secs(300))
            .await
            .unwrap();
        assert!(!store
            .revoke("agent1", "docker restart", "host1")
            .await
            .unwrap());
        let live = store.list().await.unwrap();
        assert_eq!(
            live.len(),
            2,
            "only the host1 grant is revoked, never the host2 scope"
        );
        assert!(live.iter().any(|(g, _)| g.target_host == "host2"));
        assert!(live.iter().any(|(g, _)| g.agent == "agent2"));
    }
}
