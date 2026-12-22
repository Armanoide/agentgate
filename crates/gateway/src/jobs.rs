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
mod anchor_tests;
#[cfg(test)]
mod tests;
