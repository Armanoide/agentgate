//! Memory user + session stores — the console runs without Postgres or
//! Redis under `fake-backend` and in tests.

use crate::clock::{Clock, SystemClock};
use application::ports::{SessionStore, UserStore};
use async_trait::async_trait;
use domain::error::CoreError;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
}

/// Memory `SessionStore`: expiry judged by an injected clock, checked lazily
/// on read — the same answer Redis TTLs give.
pub struct MemorySessionStore {
    sessions: Mutex<HashMap<String, (String, Instant)>>,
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
        self.sessions.lock().unwrap().insert(
            token.to_string(),
            (username.to_string(), self.clock.now() + ttl),
        );
        Ok(())
    }

    async fn get(&self, token: &str) -> Result<Option<String>, CoreError> {
        let mut sessions = self.sessions.lock().unwrap();
        match sessions.get(token) {
            Some((username, deadline)) if *deadline > self.clock.now() => {
                Ok(Some(username.clone()))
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
}
