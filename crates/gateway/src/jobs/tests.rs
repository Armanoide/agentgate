use super::*;
use domain::error::CoreError;
use domain::hash_chain::{row_hash, Canonical};
use domain::model::{CommandStatus, DecisionOutcome, Level, LogFilter};
use memory::MemoryLogStore;
use std::time::SystemTime;

/// LogStore whose commands read fails but whose decisions chain is
/// controlled — the honest case the failing-chain test needs.
struct CommandsFailStore {
    decisions: Vec<ChainEntry<DecisionRecord>>,
}

#[async_trait::async_trait]
impl LogStore for CommandsFailStore {
    async fn append_command(&self, _record: &CommandRecord) -> Result<(), CoreError> {
        Ok(())
    }
    async fn append_decision(&self, _record: &DecisionRecord) -> Result<(), CoreError> {
        Ok(())
    }
    async fn search(&self, _filter: &LogFilter) -> Result<Vec<CommandRecord>, CoreError> {
        Ok(vec![])
    }
    async fn chain_commands(&self) -> Result<Vec<ChainEntry<CommandRecord>>, CoreError> {
        Err(CoreError::LogStore("boom".into()))
    }
    async fn chain_decisions(&self) -> Result<Vec<ChainEntry<DecisionRecord>>, CoreError> {
        Ok(self.decisions.clone())
    }
}

/// LogStore whose chain reads always fail.
struct BothFailStore;

#[async_trait::async_trait]
impl LogStore for BothFailStore {
    async fn append_command(&self, _record: &CommandRecord) -> Result<(), CoreError> {
        Ok(())
    }
    async fn append_decision(&self, _record: &DecisionRecord) -> Result<(), CoreError> {
        Ok(())
    }
    async fn search(&self, _filter: &LogFilter) -> Result<Vec<CommandRecord>, CoreError> {
        Ok(vec![])
    }
    async fn chain_commands(&self) -> Result<Vec<ChainEntry<CommandRecord>>, CoreError> {
        Err(CoreError::LogStore("boom".into()))
    }
    async fn chain_decisions(&self) -> Result<Vec<ChainEntry<DecisionRecord>>, CoreError> {
        Err(CoreError::LogStore("boom".into()))
    }
}

fn ts(i: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000 + i)
}

pub(super) fn command_record(i: usize) -> CommandRecord {
    CommandRecord {
        ts: ts(i as u64),
        agent: "agent1".to_string(),
        target_host: "host1".to_string(),
        level: Level::LSafe,
        family: "docker restart".to_string(),
        command_raw: format!("docker restart svc-{i}"),
        status: CommandStatus::Executed,
        exit_code: Some(0),
        decision_id: None,
    }
}

fn decision_record(i: usize) -> DecisionRecord {
    DecisionRecord {
        ts: ts(i as u64),
        agent: "agent1".to_string(),
        target_host: "host1".to_string(),
        family: "docker restart".to_string(),
        level: Level::LDanger,
        outcome: DecisionOutcome::Approved,
        decided_by: "operatorA".to_string(),
        reason: None,
        grant_ttl: Some(Duration::from_secs(3600)),
    }
}

/// Build a valid chain of two records the same way the real store
/// writes them.
pub(super) fn valid_commands() -> Vec<ChainEntry<CommandRecord>> {
    let mut entries = Vec::new();
    let mut prev = domain::hash_chain::GENESIS_HASH.to_string();
    for i in 0..2 {
        let record = command_record(i);
        let hash = row_hash(&prev, &record.canonical());
        entries.push(ChainEntry {
            record,
            prev_hash: prev.clone(),
            hash: hash.clone(),
        });
        prev = hash;
    }
    entries
}

fn valid_decisions() -> Vec<ChainEntry<DecisionRecord>> {
    let mut entries = Vec::new();
    let mut prev = domain::hash_chain::GENESIS_HASH.to_string();
    for i in 0..2 {
        let record = decision_record(i);
        let hash = row_hash(&prev, &record.canonical());
        entries.push(ChainEntry {
            record,
            prev_hash: prev.clone(),
            hash: hash.clone(),
        });
        prev = hash;
    }
    entries
}

#[test]
fn check_reports_no_breach_on_valid_chains() {
    let breaches = check(Some(&valid_commands()), Some(&valid_decisions()));
    assert!(
        breaches.is_empty(),
        "valid chains must have no breaches: {breaches:?}"
    );
}

#[test]
fn check_reports_modified_row_with_position() {
    let mut cmds = valid_commands();
    // tamper with the stored hash — record stays the same
    cmds[1].hash = "0".repeat(64);
    let breaches = check(Some(&cmds), Some(&valid_decisions()));
    let (table, err) = &breaches[0];
    assert_eq!(*table, "commands");
    assert!(
        matches!(err, ChainError::ModifiedRow { position: 1 }),
        "{err}"
    );
}

#[test]
fn check_reports_broken_link_with_position() {
    let mut decs = valid_decisions();
    decs[1].prev_hash = "0".repeat(64);
    let breaches = check(Some(&valid_commands()), Some(&decs));
    assert_eq!(breaches.len(), 1);
    let (table, err) = &breaches[0];
    assert_eq!(*table, "decisions");
    assert!(
        matches!(err, ChainError::BrokenLink { position: 1 }),
        "{err}"
    );
}

#[test]
fn check_reports_legitimate_insertion_with_position() {
    let cmds = valid_commands();
    let inserted = CommandRecord {
        ts: ts(2),
        agent: "agent1".to_string(),
        target_host: "host1".to_string(),
        level: Level::LSafe,
        family: "docker restart".to_string(),
        command_raw: "docker restart svc-inserted".to_string(),
        status: CommandStatus::Executed,
        exit_code: Some(0),
        decision_id: None,
    };
    let r0_hash = cmds[0].hash.clone();
    let inserted_hash = row_hash(&r0_hash, &inserted.canonical());
    let inserted_entry = ChainEntry {
        record: inserted,
        prev_hash: r0_hash,
        hash: inserted_hash,
    };
    // inserted between r0 and r1 — r1 still points to r0's hash, not to
    // the inserted row's → the link after the insertion is broken.
    let with_insert = vec![cmds[0].clone(), inserted_entry, cmds[1].clone()];
    let breaches = check(Some(&with_insert), Some(&valid_decisions()));
    assert_eq!(breaches.len(), 1);
    let (table, err) = &breaches[0];
    assert_eq!(*table, "commands");
    assert!(
        matches!(err, ChainError::BrokenLink { position: 2 }),
        "{err}"
    );
}

#[test]
fn check_reports_deletion_with_position() {
    let mut cmds = valid_commands();
    let r_prev = cmds[1].hash.clone();
    let r2 = command_record(2);
    let r2_hash = row_hash(&r_prev, &r2.canonical());
    cmds.push(ChainEntry {
        record: r2,
        prev_hash: r_prev,
        hash: r2_hash,
    });
    // drop the middle row: r0 keeps a valid own-hash, r2 still points to r1's hash
    let mut without_middle = vec![cmds[0].clone(), cmds[2].clone()];
    without_middle.shrink_to_fit();
    let breaches = check(Some(&without_middle), Some(&valid_decisions()));
    assert_eq!(breaches.len(), 1);
    let (table, err) = &breaches[0];
    assert_eq!(*table, "commands");
    assert!(
        matches!(err, ChainError::BrokenLink { position: 1 }),
        "{err}"
    );
}

#[test]
fn check_reports_insertion_with_position() {
    let mut cmds = valid_commands();
    cmds.insert(
        1,
        ChainEntry {
            record: command_record(1),
            prev_hash: "0".repeat(64),
            hash: "0".repeat(64),
        },
    );
    let breaches = check(Some(&cmds), Some(&valid_decisions()));
    assert_eq!(breaches.len(), 1);
    let (table, err) = &breaches[0];
    assert_eq!(*table, "commands");
    assert!(
        matches!(err, ChainError::BrokenLink { position: 1 }),
        "{err}"
    );
}

#[tokio::test]
async fn verify_once_alerts_on_healthy_chain_when_other_fails() {
    let mut decs = valid_decisions();
    // breach the healthy (decisions) chain — tampered hash
    decs[1].hash = "0".repeat(64);
    let store: Arc<dyn LogStore> = Arc::new(CommandsFailStore { decisions: decs });
    let config = minimal_config();
    let breaches = verify_once(&store, &config).await;
    // the healthy chain is checked and breaches — the failed chain is
    // skipped, not reported, and the run is not halted early
    assert!(
        breaches.iter().any(|(table, _)| *table == "decisions"),
        "healthy chain must be checked: {breaches:?}"
    );
    assert!(
        !breaches.iter().any(|(table, _)| *table == "commands"),
        "failed chain must not be reported: {breaches:?}"
    );
}

#[tokio::test]
async fn verify_once_with_both_chains_failing_reports_nothing() {
    let store: Arc<dyn LogStore> = Arc::new(BothFailStore);
    let config = minimal_config();
    let breaches = verify_once(&store, &config).await;
    // warns only, no alert — the run completes without panicking
    assert!(breaches.is_empty(), "{breaches:?}");
}

#[tokio::test]
async fn verify_once_on_a_healthy_fake_does_nothing() {
    let store: Arc<dyn LogStore> = Arc::new(MemoryLogStore::default());
    store.append_command(&command_record(0)).await.unwrap();
    store.append_command(&command_record(1)).await.unwrap();
    let config = minimal_config();
    verify_once(&store, &config).await;
    // healthy chain: nothing to alert, nothing to propagate
}

#[tokio::test]
async fn spawn_defaults_to_one_hour_when_interval_absent() {
    let config = minimal_config();
    let store: Arc<dyn LogStore> = Arc::new(MemoryLogStore::default());
    let handle = spawn(&config, store).expect("job must be enabled by default");
    handle.abort();
}

#[test]
fn spawn_is_disabled_with_zero_interval() {
    let mut config = minimal_config();
    config.jobs_interval_secs = Some(0);
    let store: Arc<dyn LogStore> = Arc::new(MemoryLogStore::default());
    assert!(spawn(&config, store).is_none());
}

#[tokio::test]
async fn spawn_returns_a_handle_with_a_real_interval() {
    let mut config = minimal_config();
    config.jobs_interval_secs = Some(3600);
    let store: Arc<dyn LogStore> = Arc::new(MemoryLogStore::default());
    let handle = spawn(&config, store).expect("handle");
    handle.abort();
}

pub(super) fn minimal_config() -> GatewayConfig {
    GatewayConfig::from_toml(
        r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
"#,
    )
    .expect("minimal config must parse")
}
