//! In-memory fakes for every port — used by the tests of later tickets so
//! pure logic runs without Redis, Postgres, OpenBao or SSH (ADR 0010).

use crate::error::CoreError;
use crate::model::{
    Command, CommandRecord, DecisionRecord, ExecOutput, Grant, LogFilter, SignatureRequest,
    SshCreds,
};
use crate::ports::{CredsProvider, GrantStore, LogStore, SignerClient, TargetExecutor};
use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::Mutex;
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

/// Fake `GrantStore`: grants held in memory with a wall-clock deadline.
#[derive(Default)]
pub struct FakeGrantStore {
    inner: Mutex<HashMap<(String, String, String), Instant>>,
}

#[async_trait]
impl GrantStore for FakeGrantStore {
    async fn put(&self, grant: &Grant, ttl: Duration) -> Result<(), CoreError> {
        let key = (
            grant.agent.clone(),
            grant.family.clone(),
            grant.target_host.clone(),
        );
        self.inner.lock().unwrap().insert(key, Instant::now() + ttl);
        Ok(())
    }

    async fn check(
        &self,
        agent: &str,
        family: &str,
        target_host: &str,
    ) -> Result<Option<Duration>, CoreError> {
        let key = (
            agent.to_string(),
            family.to_string(),
            target_host.to_string(),
        );
        let guard = self.inner.lock().unwrap();
        match guard.get(&key) {
            Some(deadline) => Ok(deadline.checked_duration_since(Instant::now())),
            None => Ok(None),
        }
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
