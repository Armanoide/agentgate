//! The `policy` subcommands: show the host's allowed operations, or fetch them
//! and write the target's policy.conf atomically with a backup of the old file.

use client::{
    build_client, drop_ca_for_http, get_policy, resolve_gateway_config, ClientError, PolicyResponse,
};
use domain::config::valid_operation;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use super::shared::operator_token;

const BACKUP_DIR: &str = "/var/backups/agentgate";

fn format_policy(operations: &[String]) -> String {
    let mut out = String::new();
    for operation in operations {
        out.push_str(operation);
        out.push('\n');
    }
    out
}

fn require_root(euid: u32) -> Result<(), String> {
    if euid == 0 {
        Ok(())
    } else {
        Err(format!(
            "policy apply must run as root (current euid {euid})"
        ))
    }
}

fn policy_file_name(path: &Path) -> &str {
    path.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("policy.conf")
}

fn backup_path(path: &Path, backup_dir: &Path, now: chrono::DateTime<chrono::Utc>) -> PathBuf {
    let name = policy_file_name(path);
    // Nanosecond stamp: two applies in the same second must not overwrite one backup.
    backup_dir.join(format!("{name}.{}", now.format("%Y-%m-%dT%H:%M:%S%.9fZ")))
}

fn validate_operations(operations: &[String]) -> Result<(), String> {
    match operations.iter().find(|line| !valid_operation(line)) {
        Some(invalid) => Err(format!(
            "gateway returned invalid operation line: {invalid}"
        )),
        None => Ok(()),
    }
}

fn write_policy(path: &Path, content: &str, backup_dir: &Path) -> Result<Option<PathBuf>, String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("cannot create policy directory {}: {e}", parent.display()))?;
    let backup = if path.exists() {
        std::fs::create_dir_all(backup_dir).map_err(|e| {
            format!(
                "cannot create backup directory {}: {e}",
                backup_dir.display()
            )
        })?;
        let backup = backup_path(path, backup_dir, chrono::Utc::now());
        std::fs::copy(path, &backup).map_err(|e| {
            format!(
                "cannot back up {} to {}: {e}",
                path.display(),
                backup.display()
            )
        })?;
        Some(backup)
    } else {
        None
    };
    let name = policy_file_name(path);
    let tmp = parent.join(format!(".{name}.tmp.{}", std::process::id()));
    let written = std::fs::File::create(&tmp).and_then(|mut file| {
        file.write_all(content.as_bytes())?;
        file.sync_all()
    });
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot write {}: {e}", tmp.display()));
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot replace {}: {e}", path.display()));
    }
    Ok(backup)
}

async fn fetch(
    host: &str,
    gateway: Option<String>,
    gateway_ca: Option<String>,
) -> Result<PolicyResponse, ExitCode> {
    let host = host.trim();
    if host.is_empty() {
        eprintln!("missing host — pass --host <host>");
        return Err(ExitCode::from(2));
    }
    let Some(operator_token) = operator_token() else {
        return Err(ExitCode::from(2));
    };
    let (gateway_url, ca) =
        match resolve_gateway_config(None, gateway.as_deref(), gateway_ca.as_deref()) {
            Ok((gateway_url, ca)) => (gateway_url, ca),
            Err(error) => {
                eprintln!("{error}");
                return Err(ExitCode::from(2));
            }
        };
    let ca = drop_ca_for_http(&gateway_url, ca);
    let http = match build_client(ca.as_deref()) {
        Ok(http) => http,
        Err(error) => {
            eprintln!("{error}");
            return Err(ExitCode::from(9));
        }
    };
    match get_policy(&http, &gateway_url, host, &operator_token).await {
        Ok(policy) => Ok(policy),
        Err(ClientError::Usage(message)) => {
            eprintln!("{message}");
            Err(ExitCode::from(2))
        }
        Err(ClientError::Connexion(message)) => {
            eprintln!("{message}");
            Err(ExitCode::from(9))
        }
    }
}

pub async fn show(host: String, gateway: Option<String>, gateway_ca: Option<String>) -> ExitCode {
    match fetch(&host, gateway, gateway_ca).await {
        Ok(policy) => {
            for operation in &policy.operations {
                println!("{operation}");
            }
            ExitCode::SUCCESS
        }
        Err(code) => code,
    }
}

pub async fn apply(
    host: String,
    gateway: Option<String>,
    gateway_ca: Option<String>,
    file: String,
) -> ExitCode {
    if let Err(message) = require_root(unsafe { libc::geteuid() }) {
        eprintln!("{message}");
        return ExitCode::from(2);
    }
    let policy = match fetch(&host, gateway, gateway_ca).await {
        Ok(policy) => policy,
        Err(code) => return code,
    };
    if let Err(message) = validate_operations(&policy.operations) {
        eprintln!("{message}");
        return ExitCode::from(9);
    }
    let path = Path::new(&file);
    let content = format_policy(&policy.operations);
    match write_policy(path, &content, Path::new(BACKUP_DIR)) {
        Ok(backup) => {
            println!(
                "wrote {} ({} operations)",
                path.display(),
                policy.operations.len()
            );
            if let Some(backup) = backup {
                println!("backup {}", backup.display());
            }
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(9)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_policy_writes_one_operation_per_line() {
        assert_eq!(
            format_policy(&[
                "restart docker nginx".into(),
                "restart systemctl cron.service".into()
            ]),
            "restart docker nginx\nrestart systemctl cron.service\n"
        );
        assert_eq!(format_policy(&[]), "");
    }

    #[test]
    fn backup_path_carries_iso8601_utc_stamp() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-28T09:30:45Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        assert_eq!(
            backup_path(
                Path::new("/etc/agentgate/policy.conf"),
                Path::new("/var/backups/agentgate"),
                now
            ),
            PathBuf::from("/var/backups/agentgate/policy.conf.2026-12-28T09:30:45.000000000Z")
        );
    }

    #[test]
    fn backup_paths_within_the_same_second_differ() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-28T09:30:45Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let next = now + chrono::Duration::nanoseconds(1);
        let path = Path::new("/etc/agentgate/policy.conf");
        let dir = Path::new("/var/backups/agentgate");
        assert_ne!(backup_path(path, dir, now), backup_path(path, dir, next));
    }

    #[test]
    fn validate_operations_accepts_dispatcher_lines_and_refuses_others() {
        assert!(validate_operations(&[
            "restart docker nginx".into(),
            "restart systemctl cron.service".into()
        ])
        .is_ok());
        let err = validate_operations(&["rm -rf /".into()]).unwrap_err();
        assert!(err.contains("invalid operation"), "{err}");
    }

    #[test]
    fn require_root_refuses_non_root() {
        assert!(require_root(0).is_ok());
        let err = require_root(1000).unwrap_err();
        assert!(err.contains("must run as root"), "{err}");
    }

    #[test]
    fn write_policy_creates_parent_backs_up_and_renames() {
        let root =
            std::env::temp_dir().join(format!("agentgate-policy-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let file = root.join("etc/agentgate/policy.conf");
        let backup_dir = root.join("backups");
        let first =
            write_policy(&file, "restart docker nginx\n", &backup_dir).expect("first write");
        assert_eq!(first, None, "no backup when the file did not exist");
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "restart docker nginx\n"
        );

        let backup = write_policy(&file, "restart systemctl cron.service\n", &backup_dir)
            .expect("second write")
            .expect("backup of existing file");
        assert!(backup.starts_with(&backup_dir));
        assert_eq!(
            std::fs::read_to_string(&backup).unwrap(),
            "restart docker nginx\n"
        );
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "restart systemctl cron.service\n"
        );
        let tmp_left = std::fs::read_dir(file.parent().unwrap())
            .unwrap()
            .any(|e| e.unwrap().file_name().to_string_lossy().contains(".tmp."));
        assert!(!tmp_left, "temp file must be renamed away");
        std::fs::remove_dir_all(&root).unwrap();
    }
}
