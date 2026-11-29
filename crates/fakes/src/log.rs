//! Fake log store — collects rows in memory for assertions.

use async_trait::async_trait;
use engine::error::CoreError;
use engine::model::{CommandRecord, DecisionRecord, LogFilter};
use engine::ports::LogStore;
use std::sync::Mutex;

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
