use chrono::{DateTime, Utc};
use domain::config::GatewayConfig;
use domain::hash_chain::{Chain, ChainEntry, GENESIS_HASH};
use domain::model::{CommandRecord, CommandStatus, DecisionOutcome, Level};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;
use uuid::Uuid;

pub(crate) struct Sandbox {
    pub(crate) dir: PathBuf,
    pub(crate) name: String,
}

impl Drop for Sandbox {
    /// Runs even on panic unwind — the host must not keep the container.
    fn drop(&mut self) {
        let status = Command::new("bash")
            .arg(script_path())
            .args(["down", &self.dir.to_string_lossy(), &self.name])
            .status();
        match status {
            Ok(s) if s.success() => println!("sandbox {} cleaned up", self.name),
            other => eprintln!("CLEANUP FAILED for {}: {other:?}", self.name),
        }
    }
}

pub(crate) fn script_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/postgres_sandbox.sh")
}

pub(crate) fn sandbox_host() -> String {
    std::env::var("AGENTGATE_TEST_HOST").unwrap_or_else(|_| "dind".into())
}

pub(crate) fn sandbox_dir() -> PathBuf {
    let target = std::env::var("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"));
    // nanosecond suffix: tests in one binary share a pid but own their sandbox
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    target.join(format!("postgres-sandbox-{}-{nanos}", std::process::id()))
}

/// Boots the sandbox and parses its KEY=VALUE report.
pub(crate) fn sandbox_up(dir: &Path) -> (String, u16) {
    let out = Command::new("bash")
        .arg(script_path())
        .args(["up", &dir.to_string_lossy()])
        .output()
        .expect("sandbox script must be runnable");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        out.status.success(),
        "sandbox up failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = |key: &str| -> String {
        stdout
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{key}=")))
            .unwrap_or_else(|| panic!("sandbox report missing {key}: {stdout}"))
            .to_string()
    };
    (
        report("NAME"),
        report("PORT").parse().expect("numeric port"),
    )
}

pub(crate) fn config(addr: &str) -> GatewayConfig {
    let toml = format!(
        r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "{addr}"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
"#
    );
    GatewayConfig::from_toml(&toml).expect("sandbox config must parse")
}

// Rebuild-from-row parsers: the store read-back must be EXACT — the hash
// chain re-hashes these records and any drift breaks verification.
pub(crate) fn level(text: &str) -> Level {
    match text {
        "LSafe" => Level::LSafe,
        "LReview" => Level::LReview,
        "LDanger" => Level::LDanger,
        other => panic!("unknown level {other}"),
    }
}

pub(crate) fn status(text: &str) -> CommandStatus {
    match text {
        "executed" => CommandStatus::Executed,
        "denied" => CommandStatus::Denied,
        "pending" => CommandStatus::Pending,
        "out_of_allowlist" => CommandStatus::OutOfAllowlist,
        other => panic!("unknown status {other}"),
    }
}

pub(crate) fn outcome(text: &str) -> DecisionOutcome {
    match text {
        "approved" => DecisionOutcome::Approved,
        "denied" => DecisionOutcome::Denied,
        "auto_grant" => DecisionOutcome::AutoGrant,
        "expired" => DecisionOutcome::Expired,
        other => panic!("unknown outcome {other}"),
    }
}

pub(crate) fn ts(row: &tokio_postgres::Row, idx: usize) -> SystemTime {
    SystemTime::from(row.get::<_, DateTime<Utc>>(idx))
}

pub(crate) const COMMAND_COLUMNS: &str = "SELECT id, ts, agent, target_host, level, family, command_raw, status, exit_code, decision_id, prev_hash, hash FROM commands ORDER BY ts ASC, id ASC";

/// Rebuild the command chain from raw rows by following the linkage: the
/// head is the row no other row points to, then each row is found by its
/// prev_hash. ts is the command's time, not insertion order — walking rows
/// in ts order would verify the wrong chain under out-of-order ts.
pub(crate) fn rebuild_chain(rows: &[tokio_postgres::Row]) -> Chain<CommandRecord> {
    let by_hash: HashMap<String, usize> = rows
        .iter()
        .enumerate()
        .map(|(i, r)| (r.get::<_, String>(11), i))
        .collect();
    let referenced: HashSet<String> = rows.iter().map(|r| r.get::<_, String>(10)).collect();
    let mut current = rows
        .iter()
        .enumerate()
        .find(|(_, r)| !referenced.contains(&r.get::<_, String>(11)))
        .map(|(i, _)| i)
        .expect("chain head must be unique");
    let mut entries: Vec<ChainEntry<CommandRecord>> = Vec::new();
    loop {
        let r = &rows[current];
        let prev_hash = r.get::<_, String>(10);
        let hash = r.get::<_, String>(11);
        entries.push(ChainEntry {
            record: CommandRecord {
                ts: ts(r, 1),
                agent: r.get(2),
                target_host: r.get(3),
                level: level(r.get(4)),
                family: r.get(5),
                command_raw: r.get(6),
                status: status(r.get(7)),
                exit_code: r.get(8),
                decision_id: r.get::<_, Option<Uuid>>(9).map(|id| id.to_string()),
            },
            prev_hash: prev_hash.clone(),
            hash: hash.clone(),
        });
        if prev_hash == GENESIS_HASH {
            break;
        }
        current = by_hash
            .get(&prev_hash)
            .copied()
            .expect("chain must not skip a row");
    }
    entries.reverse();
    assert_eq!(
        entries.len(),
        rows.len(),
        "every row must be in the chain — a fork leaves rows out"
    );
    Chain { entries }
}
