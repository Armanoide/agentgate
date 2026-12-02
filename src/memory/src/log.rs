//! Memory log store — keeps a real in-memory chain so the journal verifies
//! the same way the Postgres adapter does (records paired with their
//! stored prev_hash/hash, oldest first).

use application::ports::LogStore;
use async_trait::async_trait;
use domain::error::CoreError;
use domain::hash_chain::{row_hash, Canonical, ChainEntry, GENESIS_HASH};
use domain::model::{CommandRecord, DecisionRecord, LogFilter};
use std::sync::Mutex;

/// Memory `LogStore`: collects rows in memory for assertions.
#[derive(Default)]
pub struct MemoryLogStore {
    commands: Mutex<Vec<ChainEntry<CommandRecord>>>,
    decisions: Mutex<Vec<ChainEntry<DecisionRecord>>>,
}

impl MemoryLogStore {
    /// All recorded command rows (test accessor).
    pub fn commands(&self) -> Vec<CommandRecord> {
        self.commands
            .lock()
            .unwrap()
            .iter()
            .map(|e| e.record.clone())
            .collect()
    }

    /// All recorded decision rows (test accessor).
    pub fn decisions(&self) -> Vec<DecisionRecord> {
        self.decisions
            .lock()
            .unwrap()
            .iter()
            .map(|e| e.record.clone())
            .collect()
    }
}

#[async_trait]
impl LogStore for MemoryLogStore {
    async fn append_command(&self, record: &CommandRecord) -> Result<(), CoreError> {
        let mut guard = self.commands.lock().unwrap();
        let prev_hash = guard
            .last()
            .map(|e| e.hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.to_string());
        let hash = row_hash(&prev_hash, &record.canonical());
        guard.push(ChainEntry {
            record: record.clone(),
            prev_hash,
            hash,
        });
        Ok(())
    }

    async fn append_decision(&self, record: &DecisionRecord) -> Result<(), CoreError> {
        let mut guard = self.decisions.lock().unwrap();
        let prev_hash = guard
            .last()
            .map(|e| e.hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.to_string());
        let hash = row_hash(&prev_hash, &record.canonical());
        guard.push(ChainEntry {
            record: record.clone(),
            prev_hash,
            hash,
        });
        Ok(())
    }

    async fn search(&self, filter: &LogFilter) -> Result<Vec<CommandRecord>, CoreError> {
        let guard = self.commands.lock().unwrap();
        Ok(guard
            .iter()
            .filter(|e| filter.agent.as_ref().is_none_or(|a| a == &e.record.agent))
            .filter(|e| {
                filter
                    .target_host
                    .as_ref()
                    .is_none_or(|h| h == &e.record.target_host)
            })
            .filter(|e| filter.level.is_none_or(|l| l == e.record.level))
            .filter(|e| {
                filter
                    .pattern
                    .as_ref()
                    .is_none_or(|p| e.record.command_raw.contains(p))
            })
            .filter(|e| filter.from.as_ref().is_none_or(|f| &e.record.ts >= f))
            .filter(|e| filter.to.as_ref().is_none_or(|t| &e.record.ts <= t))
            .map(|e| e.record.clone())
            .collect())
    }

    async fn chain_commands(&self) -> Result<Vec<ChainEntry<CommandRecord>>, CoreError> {
        Ok(self.commands.lock().unwrap().clone())
    }

    async fn chain_decisions(&self) -> Result<Vec<ChainEntry<DecisionRecord>>, CoreError> {
        Ok(self.decisions.lock().unwrap().clone())
    }
}
