//! Periodic hash-chain verification. Read-only background task: recomputes
//! both chains (commands + decisions) and publishes an ntfy alert when a
//! row lies — with the table and position, never a silent log line. The
//! authorization path never calls the job; a job failure is a log line,
//! never a daemon panic.
//!
//! Alerts are off by default (unset config) and only fire when the whole
//! ntfy set is present. The job must never block the gateway: it reads with
//! its own per-op connections and errors are logged, not propagated.

use application::ports::LogStore;
use domain::config::GatewayConfig;
use domain::hash_chain::{Chain, ChainEntry, ChainError};
use domain::model::{CommandRecord, DecisionRecord};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// Spawn the background verification loop. Returns the detached handle, or
/// `None` when the job is disabled (`jobs_interval_secs` is 0). The first
/// tick runs immediately at startup, then on the interval.
pub fn spawn(
    config: &GatewayConfig,
    logs: Arc<dyn LogStore>,
) -> Option<tokio::task::JoinHandle<()>> {
    let interval = config.jobs_interval_secs.unwrap_or(3600);
    if interval == 0 {
        return None;
    }
    let config = config.clone();
    Some(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(interval));
        loop {
            ticker.tick().await;
            verify_once(&logs, &config).await;
        }
    }))
}

/// The row whose hash no other row points to — the tip. Mirrors the rule in
/// `order_by_linkage`: a row whose hash is not any other row's prev_hash.
fn tip_of<T>(entries: &[ChainEntry<T>]) -> Option<&ChainEntry<T>> {
    let referenced: HashSet<&str> = entries.iter().map(|e| e.prev_hash.as_str()).collect();
    entries
        .iter()
        .find(|e| !referenced.contains(e.hash.as_str()))
}

/// Last-seen tip per table, read from the state file. Missing file → empty.
/// Parse line-by-line "table\thash" (first tab); lines that don't split or
/// carry an unknown table are skipped silently. Only an empty file
/// or one with zero valid entries warns — a partially-corrupt file is
/// skipped line-by-line and the returned map only holds the valid lines.
fn load_anchor(path: &Path) -> HashMap<&'static str, String> {
    let mut out = HashMap::new();
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => return out,
    };
    if text.trim().is_empty() {
        tracing::warn!(
            "jobs: anchor state file {} is empty — starting fresh",
            path.display()
        );
        return out;
    }
    for line in text.lines() {
        let Some((table, hash)) = line.split_once('\t') else {
            continue;
        };
        let Some(table) = (match table {
            "commands" => Some("commands"),
            "decisions" => Some("decisions"),
            _ => None,
        }) else {
            continue;
        };
        let hash = hash.trim();
        if hash.is_empty() {
            continue;
        }
        out.insert(table, hash.to_string());
    }
    if out.is_empty() {
        tracing::warn!(
            "jobs: anchor state file {} has no valid entries — starting fresh",
            path.display()
        );
        return HashMap::new();
    }
    out
}

/// Write the full anchor map via "{path}.tmp" + rename. No parent dirs are
/// created — if the parent is missing, warn and skip.
fn write_anchor(path: &Path, anchor: &HashMap<&'static str, String>) {
    if !path.parent().is_some_and(|p| p.exists()) {
        tracing::warn!(
            "jobs: anchor state file parent missing for {} — skipping write",
            path.display()
        );
        return;
    }
    let mut body = String::new();
    for (table, hash) in anchor {
        body.push_str(table);
        body.push('\t');
        body.push_str(hash);
        body.push('\n');
    }
    let tmp = format!("{}.tmp", path.display());
    if let Err(e) = std::fs::write(&tmp, &body) {
        tracing::warn!("jobs: cannot write anchor tmp {tmp}: {e}");
        return;
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        tracing::warn!("jobs: cannot rename {tmp} -> {}: {e}", path.display());
    }
}

/// Anchor check for one chain that read OK: pushes a "tip head lost" reason when the
/// stored head is gone, and returns the new tip for the state file. Runs regardless of
/// breach; the anchor only advances on a chain that passed verify.
fn anchor_for<T>(
    table: &'static str,
    entries: &[ChainEntry<T>],
    breaches: &[(&'static str, ChainError)],
    stored_map: &HashMap<&'static str, String>,
    reasons: &mut Vec<(&'static str, String)>,
) -> Option<(&'static str, String)> {
    if entries.is_empty() {
        if stored_map.contains_key(table) {
            reasons.push((table, "tip head lost (chain empty)".to_string()));
        }
        return None;
    }
    if let Some(h) = stored_map.get(table) {
        if !entries.iter().any(|e| &e.hash == h) {
            let tip = tip_of(entries)
                .map(|e| e.hash.as_str())
                .unwrap_or("unknown");
            reasons.push((
                table,
                format!("tip head lost (stored {:.8}, current {:.8})", h, tip),
            ));
        }
    }
    if breaches.iter().any(|(t, _)| *t == table) {
        return None;
    }
    let tip_entry = tip_of(entries)?;
    Some((table, tip_entry.hash.to_string()))
}

/// One tick — read both chains independently, verify whatever read OK, and
/// alert on whatever breaks or goes missing. A failed read warns and skips that chain only;
/// the healthy chain is still verified. Never panics: a read failure or an
/// alert failure is logged and the loop goes on to the next tick. Returns
/// the reasons found (for tests).
async fn verify_once(
    logs: &Arc<dyn LogStore>,
    config: &GatewayConfig,
) -> Vec<(&'static str, String)> {
    let cmds = match logs.chain_commands().await {
        Ok(c) => Some(c),
        Err(e) => {
            tracing::warn!("jobs: commands chain read failed: {e}");
            None
        }
    };
    let decisions = match logs.chain_decisions().await {
        Ok(d) => Some(d),
        Err(e) => {
            tracing::warn!("jobs: decisions chain read failed: {e}");
            None
        }
    };
    let breaches = check(cmds.as_deref(), decisions.as_deref());
    let mut reasons: Vec<(&'static str, String)> = breaches
        .iter()
        .map(|(table, err)| (*table, err.to_string()))
        .collect();

    let mut anchor: Option<HashMap<&'static str, String>> = None;
    if let Some(state_path) = config.chain_state_file.as_ref() {
        let stored_map = load_anchor(state_path);
        let mut new_anchor = stored_map.clone();
        let mut any_healthy = false;
        if let Some(entries) = cmds.as_deref() {
            if let Some((table, head)) =
                anchor_for("commands", entries, &breaches, &stored_map, &mut reasons)
            {
                new_anchor.insert(table, head);
                any_healthy = true;
            }
        }
        if let Some(entries) = decisions.as_deref() {
            if let Some((table, head)) =
                anchor_for("decisions", entries, &breaches, &stored_map, &mut reasons)
            {
                new_anchor.insert(table, head);
                any_healthy = true;
            }
        }
        if any_healthy {
            anchor = Some(new_anchor);
        }
    }

    if !reasons.is_empty() {
        let body = reasons
            .iter()
            .map(|(table, reason)| format!("{table}: {reason}"))
            .collect::<Vec<_>>()
            .join("\n");
        alert_ntfy(config, "agentgate: hash chain broken", &body).await;
    }
    if let (Some(path), Some(map)) = (config.chain_state_file.as_ref(), anchor.as_ref()) {
        write_anchor(path, map);
    }
    reasons
}

/// Pure — one chain each; returns (table, error) with the first position.
/// Chains whose read failed (`None`) are neither verified nor reported.
fn check(
    cmds: Option<&[ChainEntry<CommandRecord>]>,
    decisions: Option<&[ChainEntry<DecisionRecord>]>,
) -> Vec<(&'static str, ChainError)> {
    let mut out = Vec::new();
    if let Some(entries) = cmds {
        if let Err(e) = (Chain {
            entries: entries.to_vec(),
        })
        .verify()
        {
            out.push(("commands", e));
        }
    }
    if let Some(entries) = decisions {
        if let Err(e) = (Chain {
            entries: entries.to_vec(),
        })
        .verify()
        {
            out.push(("decisions", e));
        }
    }
    out
}

/// Publish one alert (10s total timeout). Disabled silently when the ntfy
/// set is incomplete.
async fn alert_ntfy(config: &GatewayConfig, title: &str, body: &str) {
    let (url, topic, user, pass_file) = match (
        config.ntfy_url.as_deref(),
        config.ntfy_topic.as_deref(),
        config.ntfy_user.as_deref(),
        config.ntfy_password_file.as_ref(),
    ) {
        (Some(u), Some(t), Some(usr), Some(pf)) => (u, t, usr, pf),
        _ => return,
    };
    let valid = !topic.is_empty()
        && topic
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !valid {
        tracing::warn!("jobs: refusing to send ntfy alert: invalid topic");
        return;
    }
    let password = match std::fs::read_to_string(pass_file) {
        Ok(p) => p.trim().to_string(),
        Err(e) => {
            tracing::warn!("jobs: ntfy password file {}: {e}", pass_file.display());
            return;
        }
    };
    let url = format!("{}/{}", url.trim_end_matches('/'), topic);
    let send = reqwest::Client::new()
        .post(url)
        .basic_auth(user, Some(password))
        .header("Title", title)
        .header("Priority", "4")
        .timeout(Duration::from_secs(10))
        .body(body.to_string())
        .send()
        .await;
    match send {
        Ok(resp) if resp.status().is_success() => {}
        Ok(resp) => tracing::warn!("jobs: ntfy publish rejected: {}", resp.status()),
        Err(e) => tracing::warn!("jobs: ntfy publish failed: {e}"),
    }
}

#[cfg(test)]
mod tests {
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

    fn command_record(i: usize) -> CommandRecord {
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
    fn valid_commands() -> Vec<ChainEntry<CommandRecord>> {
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

    fn minimal_config() -> GatewayConfig {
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
}
