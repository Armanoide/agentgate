//! Memory user + session stores — the console runs without Postgres or
//! Redis under `fake-backend` and in tests.

use crate::clock::{Clock, SystemClock};
use application::ports::{SessionStore, UserStore};
use async_trait::async_trait;
use domain::error::CoreError;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Memory `UserStore`: the unique-username constraint is enforced here too,
/// mirroring Postgres.
#[derive(Default)]
pub struct MemoryUserStore {
    users: Mutex<Vec<(String, String)>>,
}

#[async_trait]
impl UserStore for MemoryUserStore {
    async fn count(&self) -> Result<usize, CoreError> {
        Ok(self.users.lock().unwrap().len())
    }

    async fn create(&self, username: &str, password_hash: &str) -> Result<(), CoreError> {
        let mut users = self.users.lock().unwrap();
        if users.iter().any(|(u, _)| u == username) {
            return Err(CoreError::LogStore(format!(
                "username {username} already exists"
            )));
        }
        users.push((username.to_string(), password_hash.to_string()));
        Ok(())
    }

    async fn create_if_empty(
        &self,
        username: &str,
        password_hash: &str,
    ) -> Result<bool, CoreError> {
        // emptiness test and push share one lock hold — no await between them,
        // so concurrent bootstraps serialize and exactly one wins
        let mut users = self.users.lock().unwrap();
        if !users.is_empty() {
            return Ok(false);
        }
        users.push((username.to_string(), password_hash.to_string()));
        Ok(true)
    }

    async fn get_by_username(&self, username: &str) -> Result<Option<String>, CoreError> {
        Ok(self
            .users
            .lock()
            .unwrap()
            .iter()
            .find(|(u, _)| u == username)
            .map(|(_, hash)| hash.clone()))
    }

    async fn update_password(
        &self,
        username: &str,
        password_hash: &str,
    ) -> Result<bool, CoreError> {
        let mut users = self.users.lock().unwrap();
        let Some((_, hash)) = users.iter_mut().find(|(u, _)| u == username) else {
            return Ok(false);
        };
        *hash = password_hash.to_string();
        Ok(true)
    }
}

struct Session {
    username: String,
    created: u64,
    started: Instant,
    deadline: Instant,
}

/// Memory `SessionStore`: expiry judged by an injected clock, checked lazily
/// on read — the same answer Redis TTLs give.
pub struct MemorySessionStore {
    sessions: Mutex<HashMap<String, Session>>,
    clock: Arc<dyn Clock>,
}

impl Default for MemorySessionStore {
    fn default() -> Self {
        Self::with_clock(Arc::new(SystemClock))
    }
}

impl MemorySessionStore {
    /// Store whose expiry follows an injected clock.
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            clock,
        }
    }
}

#[async_trait]
impl SessionStore for MemorySessionStore {
    async fn create(&self, token: &str, username: &str, ttl: Duration) -> Result<(), CoreError> {
        let started = self.clock.now();
        self.sessions.lock().unwrap().insert(
            token.to_string(),
            Session {
                username: username.to_string(),
                // shortcut: created uses wall-clock epoch while deadlines use the injected clock, so tests cannot control created_at
                created: now_epoch_secs(),
                started,
                deadline: started + ttl,
            },
        );
        Ok(())
    }

    async fn get(&self, token: &str) -> Result<Option<String>, CoreError> {
        let mut sessions = self.sessions.lock().unwrap();
        match sessions.get(token) {
            Some(session) if session.deadline > self.clock.now() => {
                Ok(Some(session.username.clone()))
            }
            Some(_) => {
                sessions.remove(token);
                Ok(None)
            }
            None => Ok(None),
        }
    }

    async fn delete(&self, token: &str) -> Result<(), CoreError> {
        self.sessions.lock().unwrap().remove(token);
        Ok(())
    }

    async fn renew(
        &self,
        token: &str,
        ttl: Duration,
        max_age: Duration,
    ) -> Result<Option<String>, CoreError> {
        let mut sessions = self.sessions.lock().unwrap();
        let now = self.clock.now();
        let Some(session) = sessions.get(token) else {
            return Ok(None);
        };
        if session.deadline <= now {
            sessions.remove(token);
            return Ok(None);
        }
        let age = now.saturating_duration_since(session.started);
        if age >= max_age {
            sessions.remove(token);
            return Ok(None);
        }
        let deadline = std::cmp::min(now + ttl, session.started + max_age);
        let session = sessions.get_mut(token).unwrap();
        session.deadline = deadline;
        Ok(Some(session.username.clone()))
    }

    async fn delete_for(&self, username: &str) -> Result<usize, CoreError> {
        let mut sessions = self.sessions.lock().unwrap();
        let before = sessions.len();
        sessions.retain(|_, s| s.username != username);
        Ok(before - sessions.len())
    }

    async fn list_for(
        &self,
        username: &str,
        current_token: &str,
    ) -> Result<Vec<(u64, bool)>, CoreError> {
        let now = self.clock.now();
        let sessions = self.sessions.lock().unwrap();
        let mut rows: Vec<(u64, bool)> = sessions
            .iter()
            .filter(|(_, s)| s.username == username && s.deadline > now)
            .map(|(token, s)| (s.created, token == current_token))
            .collect();
        rows.sort_unstable_by_key(|row| std::cmp::Reverse(row.0));
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::MemoryClock;

    #[tokio::test]
    async fn renew_extends_the_deadline() {
        let clock = Arc::new(MemoryClock::default());
        let store = MemorySessionStore::with_clock(clock.clone());
        store
            .create("tok", "operator", Duration::from_secs(60))
            .await
            .unwrap();

        clock.advance(Duration::from_secs(30));
        assert_eq!(
            store
                .renew("tok", Duration::from_secs(60), Duration::from_secs(3600))
                .await
                .unwrap()
                .as_deref(),
            Some("operator")
        );

        // 70 s total: past the original 60 s deadline, alive because renewed
        clock.advance(Duration::from_secs(40));
        assert_eq!(store.get("tok").await.unwrap().as_deref(), Some("operator"));
    }

    #[tokio::test]
    async fn renew_caps_at_max_age_and_deletes_too_old_sessions() {
        let clock = Arc::new(MemoryClock::default());
        let store = MemorySessionStore::with_clock(clock.clone());
        store
            .create("tok", "operator", Duration::from_secs(3600))
            .await
            .unwrap();

        clock.advance(Duration::from_secs(3600));
        assert_eq!(
            store
                .renew("tok", Duration::from_secs(3600), Duration::from_secs(3600))
                .await
                .unwrap(),
            None,
            "age == max_age is too old"
        );
        assert_eq!(store.get("tok").await.unwrap(), None, "deleted");
    }

    #[tokio::test]
    async fn renew_with_zero_max_age_always_rejects() {
        let store = MemorySessionStore::default();
        store
            .create("tok", "operator", Duration::from_secs(60))
            .await
            .unwrap();
        assert_eq!(
            store
                .renew("tok", Duration::from_secs(60), Duration::ZERO)
                .await
                .unwrap(),
            None
        );
        assert_eq!(store.get("tok").await.unwrap(), None);
    }

    #[tokio::test]
    async fn delete_for_and_list_for_scope_to_username() {
        let clock = Arc::new(MemoryClock::default());
        let store = MemorySessionStore::with_clock(clock.clone());
        store
            .create("a1", "alice", Duration::from_secs(60))
            .await
            .unwrap();
        store
            .create("a2", "alice", Duration::from_secs(60))
            .await
            .unwrap();
        store
            .create("b1", "bob", Duration::from_secs(60))
            .await
            .unwrap();

        let rows = store.list_for("alice", "a2").await.unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().any(|&(_, current)| current), "a2 is current");
        assert_eq!(rows.iter().filter(|&&(_, current)| current).count(), 1);
        assert_eq!(store.delete_for("alice").await.unwrap(), 2);
        assert_eq!(store.list_for("alice", "a1").await.unwrap().len(), 0);
        assert_eq!(store.get("b1").await.unwrap().as_deref(), Some("bob"));
    }

    #[tokio::test]
    async fn update_password_replaces_only_an_existing_account() {
        let store = MemoryUserStore::default();
        store.create("operator", "old-hash").await.unwrap();
        assert!(store.update_password("operator", "new-hash").await.unwrap());
        assert_eq!(
            store.get_by_username("operator").await.unwrap().as_deref(),
            Some("new-hash")
        );
        assert!(!store.update_password("ghost", "x").await.unwrap());
    }
}
