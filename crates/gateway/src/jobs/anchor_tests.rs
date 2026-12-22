use super::tests::{command_record, minimal_config, valid_commands};
use super::*;
use domain::error::CoreError;
use domain::model::LogFilter;
use memory::MemoryLogStore;

fn anchor_path(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "agentgate-test-{}-{}.anchor",
        std::process::id(),
        name
    ))
}

#[tokio::test]
async fn anchor_writes_state_on_first_tick() {
    let store: Arc<dyn LogStore> = Arc::new(MemoryLogStore::default());
    for i in 0..3 {
        store.append_command(&command_record(i)).await.unwrap();
    }
    let path = anchor_path("first-tick");
    let _ = std::fs::remove_file(&path);
    let mut config = minimal_config();
    config.chain_state_file = Some(path.clone());
    verify_once(&store, &config).await;
    let chain = store.chain_commands().await.unwrap();
    let tip = tip_of(&chain).unwrap().hash.clone();
    let text = std::fs::read_to_string(&path).expect("anchor file must be written");
    assert!(
        text.contains(&format!("commands\t{tip}")),
        "unexpected: {text}"
    );
    std::fs::remove_file(&path).ok();
}

#[tokio::test]
async fn anchor_silent_when_head_unchanged() {
    let store: Arc<dyn LogStore> = Arc::new(MemoryLogStore::default());
    for i in 0..3 {
        store.append_command(&command_record(i)).await.unwrap();
    }
    let path = anchor_path("unchanged");
    let _ = std::fs::remove_file(&path);
    let mut config = minimal_config();
    config.chain_state_file = Some(path.clone());
    verify_once(&store, &config).await;
    let second = verify_once(&store, &config).await;
    assert!(
        !second.iter().any(|(_, r)| r.contains("tip head lost")),
        "second tick must not report tip loss: {second:?}"
    );
    std::fs::remove_file(&path).ok();
}

#[tokio::test]
async fn anchor_alerts_when_tip_disappears() {
    let store: Arc<dyn LogStore> = Arc::new(MemoryLogStore::default());
    for i in 0..3 {
        store.append_command(&command_record(i)).await.unwrap();
    }
    let path = anchor_path("disappears");
    std::fs::write(&path, format!("commands\t{}\n", "0".repeat(64))).unwrap();
    let mut config = minimal_config();
    config.chain_state_file = Some(path.clone());
    let reasons = verify_once(&store, &config).await;
    assert!(
        reasons
            .iter()
            .any(|(t, r)| *t == "commands" && r.contains("tip head lost")),
        "expected tip-loss anchor reason: {reasons:?}"
    );
    std::fs::remove_file(&path).ok();
}

#[tokio::test]
async fn anchor_append_is_silent_when_head_is_ancestor() {
    let store: Arc<dyn LogStore> = Arc::new(MemoryLogStore::default());
    for i in 0..3 {
        store.append_command(&command_record(i)).await.unwrap();
    }
    let path = anchor_path("ancestor");
    let chain = store.chain_commands().await.unwrap();
    let middle = chain[1].hash.clone();
    std::fs::write(&path, format!("commands\t{middle}\n")).unwrap();
    let mut config = minimal_config();
    config.chain_state_file = Some(path.clone());
    let reasons = verify_once(&store, &config).await;
    assert!(
        !reasons.iter().any(|(_, r)| r.contains("tip head lost")),
        "ancestor head must be silent: {reasons:?}"
    );
    let tip = tip_of(&chain).unwrap().hash.clone();
    let text = std::fs::read_to_string(&path).expect("anchor file must be written");
    assert!(
        text.contains(&format!("commands\t{tip}")),
        "unexpected: {text}"
    );
    std::fs::remove_file(&path).ok();
}

/// Store whose commands chain is controlled, for tampered-chain tests.
struct TamperedCommandsStore {
    commands: Vec<ChainEntry<CommandRecord>>,
}

#[async_trait::async_trait]
impl LogStore for TamperedCommandsStore {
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
        Ok(self.commands.clone())
    }
    async fn chain_decisions(&self) -> Result<Vec<ChainEntry<DecisionRecord>>, CoreError> {
        Ok(vec![])
    }
}

#[tokio::test]
async fn anchor_alerts_when_tip_disappears_under_breach() {
    let mut cmds = valid_commands();
    cmds[1].hash = "0".repeat(64);
    let store: Arc<dyn LogStore> = Arc::new(TamperedCommandsStore { commands: cmds });
    let path = anchor_path("tip-disappears-under-breach");
    let _ = std::fs::remove_file(&path);
    std::fs::write(&path, format!("commands\t{}\n", "1".repeat(64))).unwrap();
    let mut config = minimal_config();
    config.chain_state_file = Some(path.clone());
    let reasons = verify_once(&store, &config).await;
    assert!(
        reasons
            .iter()
            .any(|(t, r)| *t == "commands" && r.contains("tip head lost")),
        "expected tip-loss anchor reason under breach: {reasons:?}"
    );
    std::fs::remove_file(&path).ok();
}

#[tokio::test]
async fn anchor_alerts_when_chain_empty_and_stored_head() {
    let store: Arc<dyn LogStore> = Arc::new(MemoryLogStore::default());
    let path = anchor_path("chain-empty-stored-head");
    let _ = std::fs::remove_file(&path);
    std::fs::write(&path, format!("commands\t{}\n", "2".repeat(64))).unwrap();
    let mut config = minimal_config();
    config.chain_state_file = Some(path.clone());
    let reasons = verify_once(&store, &config).await;
    assert!(
        reasons
            .iter()
            .any(|(t, r)| *t == "commands" && r.contains("tip head lost (chain empty)")),
        "expected empty-chain tip-loss reason: {reasons:?}"
    );
    std::fs::remove_file(&path).ok();
}
