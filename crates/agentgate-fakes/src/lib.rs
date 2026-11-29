//! In-memory fakes for every port, so pure logic runs without Redis,
//! Postgres, OpenBao or SSH.

use agentgate_core::error::CoreError;
use agentgate_core::grant::matches;
use agentgate_core::model::{
    ApprovalRequest, Command, CommandRecord, DecisionRecord, ExecOutput, Grant, LogFilter,
    SignatureRequest, SshCreds,
};
use agentgate_core::ports::{
    ApprovalStore, CredsProvider, GrantStore, LogStore, SignerClient, TargetExecutor,
};
use agentgate_core::request::request_key;
use async_trait::async_trait;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Fake `CredsProvider`: returns a fixed throwaway cert with a 10-min TTL.
#[derive(Default)]
pub struct FakeCredsProvider;

#[async_trait]
impl CredsProvider for FakeCredsProvider {
    async fn get_ssh_creds(
        &self,
        _target_host: &str,
        user: &str,
    ) -> Result<(SshCreds, Duration), CoreError> {
        let creds = SshCreds {
            username: user.to_string(),
            private_key_pem: "-----FAKE PRIVATE KEY-----".to_string(),
            certificate_pem: Some("-----FAKE CERTIFICATE-----".to_string()),
        };
        Ok((creds, Duration::from_secs(600)))
    }
}

/// Clock seam: expiry tests inject a controllable clock instead of sleeping.
pub trait Clock: Send + Sync {
    fn now(&self) -> Instant;
}

/// Wall-clock default — the real Redis adapter uses native TTL, not this.
#[derive(Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// Manually advanced clock: deterministic expiry, zero real sleeps.
pub struct FakeClock {
    epoch: Instant,
    offset: Mutex<Duration>,
}

impl Default for FakeClock {
    fn default() -> Self {
        Self {
            epoch: Instant::now(),
            offset: Mutex::new(Duration::ZERO),
        }
    }
}

impl FakeClock {
    /// Move time forward — grants past their deadline expire immediately.
    pub fn advance(&self, by: Duration) {
        *self.offset.lock().unwrap() += by;
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Instant {
        self.epoch + *self.offset.lock().unwrap()
    }
}

/// Fake `GrantStore`: grants held in memory, expiry judged by an injected clock.
pub struct FakeGrantStore {
    inner: Mutex<Vec<(Grant, Instant)>>,
    clock: Arc<dyn Clock>,
}

impl Default for FakeGrantStore {
    fn default() -> Self {
        Self::with_clock(Arc::new(SystemClock))
    }
}

impl FakeGrantStore {
    /// Store whose expiry follows an injected clock.
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            inner: Mutex::new(Vec::new()),
            clock,
        }
    }
}

#[async_trait]
impl GrantStore for FakeGrantStore {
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

    /// Expired entries are dropped; the key is matched exactly.
    fn prune_and_find(&self, key: &str) -> Option<ApprovalRequest> {
        let now = self.clock.now();
        let mut inner = self.inner.lock().unwrap();
        inner.retain(|(_, _, deadline)| *deadline > now);
        inner
            .iter()
            .find(|(existing, _, _)| existing == key)
            .map(|(_, request, _)| request.clone())
    }
}

#[async_trait]
impl ApprovalStore for FakeApprovalStore {
    async fn create(&self, request: &ApprovalRequest, ttl: Duration) -> Result<bool, CoreError> {
        let key = request_key(&request.agent, &request.family, &request.target_host);
        let now = self.clock.now();
        let mut inner = self.inner.lock().unwrap();
        inner.retain(|(_, _, deadline)| *deadline > now);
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
    ) -> Result<Option<ApprovalRequest>, CoreError> {
        let key = request_key(agent, family, target_host);
        Ok(self.prune_and_find(&key))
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

/// Fake `LogStore`: collects rows in memory for assertions.
#[derive(Default)]
pub struct FakeLogStore {
    commands: Mutex<Vec<CommandRecord>>,
    decisions: Mutex<Vec<DecisionRecord>>,
}

impl FakeLogStore {
    /// All recorded command rows (test accessor).
    pub fn commands(&self) -> Vec<CommandRecord> {
        self.commands.lock().unwrap().clone()
    }

    /// All recorded decision rows (test accessor).
    pub fn decisions(&self) -> Vec<DecisionRecord> {
        self.decisions.lock().unwrap().clone()
    }
}

#[async_trait]
impl LogStore for FakeLogStore {
    async fn append_command(&self, record: &CommandRecord) -> Result<(), CoreError> {
        self.commands.lock().unwrap().push(record.clone());
        Ok(())
    }

    async fn append_decision(&self, record: &DecisionRecord) -> Result<(), CoreError> {
        self.decisions.lock().unwrap().push(record.clone());
        Ok(())
    }

    async fn search(&self, filter: &LogFilter) -> Result<Vec<CommandRecord>, CoreError> {
        let guard = self.commands.lock().unwrap();
        Ok(guard
            .iter()
            .filter(|r| filter.agent.as_ref().is_none_or(|a| a == &r.agent))
            .filter(|r| {
                filter
                    .target_host
                    .as_ref()
                    .is_none_or(|h| h == &r.target_host)
            })
            .filter(|r| filter.level.is_none_or(|l| l == r.level))
            .filter(|r| {
                filter
                    .pattern
                    .as_ref()
                    .is_none_or(|p| r.command_raw.contains(p))
            })
            .filter(|r| filter.from.as_ref().is_none_or(|f| &r.ts >= f))
            .filter(|r| filter.to.as_ref().is_none_or(|t| &r.ts <= t))
            .cloned()
            .collect())
    }
}

/// Fake `SignerClient`: returns a fixed 64-byte signature.
#[derive(Default)]
pub struct FakeSignerClient;

#[async_trait]
impl SignerClient for FakeSignerClient {
    async fn sign(&self, _request: &SignatureRequest) -> Result<Vec<u8>, CoreError> {
        Ok(vec![0xAB; 64])
    }
}

/// Fake `TargetExecutor`: echoes a canned output, no SSH.
#[derive(Default)]
pub struct FakeTargetExecutor;

#[async_trait]
impl TargetExecutor for FakeTargetExecutor {
    async fn execute(&self, command: &Command, _creds: &SshCreds) -> Result<ExecOutput, CoreError> {
        Ok(ExecOutput {
            stdout: format!("fake-exec: {}", command.raw),
            stderr: String::new(),
            exit_code: 0,
        })
    }
}
