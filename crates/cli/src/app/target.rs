//! The `target install` subcommand: install the root-owned dispatcher,
//! sudoers rule and policy.conf on a target host.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicUsize, Ordering};

const DISPATCHER_PATH: &str = "/usr/local/libexec/agentgate-dispatch";
const SUDOERS_PATH: &str = "/etc/sudoers.d/agentgate";
const POLICY_PATH: &str = "/etc/agentgate/policy.conf";

const DISPATCHER_TEMPLATE: &str = include_str!("../../../../prod/target/agentgate-dispatch");
const SUDOERS_TEMPLATE: &str = include_str!("../../../../prod/target/sudoers.agentgate");
const POLICY_TEMPLATE: &str = include_str!("../../../../prod/target/policy.conf.example");

/// Errors carry their exit code: refusal 2, validation/I/O failure 9.
type Failure = (u8, String);

pub fn install(force: bool) -> ExitCode {
    if let Err(message) = require_root(unsafe { libc::geteuid() }) {
        eprintln!("{message}");
        return ExitCode::from(2);
    }
    match install_under(Path::new("/"), force, run_visudo) {
        Ok(lines) => {
            for line in lines {
                println!("{line}");
            }
            println!("next: agentgate policy apply --host <host>");
            ExitCode::SUCCESS
        }
        Err((code, message)) => {
            eprintln!("{message}");
            ExitCode::from(code)
        }
    }
}

fn require_root(euid: u32) -> Result<(), String> {
    if euid == 0 {
        Ok(())
    } else {
        Err(format!(
            "target install must run as root (current euid {euid})"
        ))
    }
}

fn under(root: &Path, absolute: &str) -> PathBuf {
    root.join(absolute.trim_start_matches('/'))
}

fn open_mode(path: &Path, mode: u32) -> std::io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
}

fn ensure_dir(path: &Path) -> Result<(), Failure> {
    if !path.exists() {
        std::fs::create_dir_all(path)
            .map_err(|e| (9, format!("create {}: {e}", path.display())))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| (9, format!("chmod {}: {e}", path.display())))?;
    }
    Ok(())
}

fn chown_root(path: &Path) -> Result<(), Failure> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| (9, format!("chown {}: invalid path", path.display())))?;
    if unsafe { libc::chown(c.as_ptr(), 0, 0) } != 0 {
        return Err((
            9,
            format!(
                "chown {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            ),
        ));
    }
    Ok(())
}

fn write_file(path: &Path, content: &str, mode: u32) -> Result<(), Failure> {
    let parent = path.parent().unwrap_or(Path::new("/"));
    ensure_dir(parent)?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = parent.join(format!(".{name}.tmp.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let written = open_mode(&tmp, mode).and_then(|mut file| {
        file.write_all(content.as_bytes())?;
        file.sync_all()
    });
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err((9, format!("write {}: {e}", tmp.display())));
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err((9, format!("replace {}: {e}", path.display())));
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| (9, format!("chmod {}: {e}", path.display())))?;
    if unsafe { libc::geteuid() } == 0 {
        chown_root(path)?;
    }
    Ok(())
}

fn validate_sudoers(
    content: &str,
    validate: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<(), Failure> {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let tmp = std::env::temp_dir().join(format!(
        "agentgate-sudoers-{}-{}.tmp",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&tmp);
    if let Err(e) = open_mode(&tmp, 0o600).and_then(|mut file| file.write_all(content.as_bytes())) {
        let _ = std::fs::remove_file(&tmp);
        return Err((9, format!("write {}: {e}", tmp.display())));
    }
    let outcome = validate(&tmp);
    let _ = std::fs::remove_file(&tmp);
    outcome.map_err(|message| (9, message))
}

fn run_visudo(path: &Path) -> Result<(), String> {
    let output = Command::new("visudo")
        .arg("-cf")
        .arg(path)
        .output()
        .map_err(|e| format!("visudo: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "visudo refused sudoers template: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

fn install_under(
    root: &Path,
    force: bool,
    validate: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<Vec<String>, Failure> {
    let dispatcher = under(root, DISPATCHER_PATH);
    let sudoers = under(root, SUDOERS_PATH);
    let policy = under(root, POLICY_PATH);
    if !force {
        for path in [&dispatcher, &sudoers] {
            if path.exists() {
                return Err((
                    2,
                    format!(
                        "{} already exists — pass --force to overwrite",
                        path.display()
                    ),
                ));
            }
        }
    }
    let write_policy = force || !policy.exists();
    validate_sudoers(SUDOERS_TEMPLATE, validate)?;

    write_file(&dispatcher, DISPATCHER_TEMPLATE, 0o755)?;
    write_file(&sudoers, SUDOERS_TEMPLATE, 0o440)?;
    let mut lines = vec![
        format!("installed {} (0755)", dispatcher.display()),
        format!("installed {} (0440)", sudoers.display()),
    ];
    if write_policy {
        write_file(&policy, POLICY_TEMPLATE, 0o644)?;
        lines.push(format!("installed {} (0644)", policy.display()));
    } else {
        lines.push(format!("kept existing {}", policy.display()));
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("agentgate-target-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp root");
        dir
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777
    }

    #[test]
    fn templates_carry_the_required_contract() {
        assert!(DISPATCHER_TEMPLATE.starts_with("#!/bin/bash\n"));
        assert!(DISPATCHER_TEMPLATE.contains("set -euo pipefail"));
        assert!(DISPATCHER_TEMPLATE.contains("POLICY=/etc/agentgate/policy.conf"));
        assert!(DISPATCHER_TEMPLATE.contains("grep -qxF -- \"$line\" \"$POLICY\""));
        assert!(DISPATCHER_TEMPLATE.contains("^[A-Za-z0-9][A-Za-z0-9._-]*$"));
        assert!(DISPATCHER_TEMPLATE.contains("^[A-Za-z0-9][A-Za-z0-9._@-]*\\.service$"));
        assert!(DISPATCHER_TEMPLATE.contains("/usr/bin/docker restart \"$target\""));
        assert!(DISPATCHER_TEMPLATE.contains("/usr/bin/systemctl restart \"$target\""));
        assert!(DISPATCHER_TEMPLATE.contains("exec \"${command[@]}\""));

        assert!(SUDOERS_TEMPLATE.contains("Defaults logfile=/var/log/sudo-agent.log"));
        assert!(SUDOERS_TEMPLATE.contains("Defaults log_input, log_output"));
        assert!(SUDOERS_TEMPLATE
            .contains("agent ALL=(root) NOPASSWD: /usr/local/libexec/agentgate-dispatch *"));

        assert!(POLICY_TEMPLATE
            .lines()
            .all(|line| line.trim().is_empty() || line.starts_with('#')));
    }

    #[test]
    fn installs_files_with_modes_and_validates_sudoers_content() {
        let root = temp_root("ok");
        let mut seen = None;
        let lines = install_under(&root, false, |path| {
            seen = Some((
                path.to_path_buf(),
                std::fs::read_to_string(path).expect("temp sudoers"),
            ));
            Ok(())
        })
        .expect("install");
        let (seen_path, seen_content) = seen.expect("validator must run");
        assert_eq!(seen_content, SUDOERS_TEMPLATE);
        assert!(!seen_path.exists(), "validation temp file is removed");

        let dispatcher = root.join("usr/local/libexec/agentgate-dispatch");
        let sudoers = root.join("etc/sudoers.d/agentgate");
        let policy = root.join("etc/agentgate/policy.conf");
        assert_eq!(mode(&dispatcher), 0o755);
        assert_eq!(mode(&sudoers), 0o440);
        assert_eq!(mode(&policy), 0o644);
        assert_eq!(mode(root.join("usr/local/libexec").as_path()), 0o755);
        assert_eq!(mode(root.join("etc/agentgate").as_path()), 0o755);
        assert_eq!(
            std::fs::read_to_string(&dispatcher).unwrap(),
            DISPATCHER_TEMPLATE
        );
        assert_eq!(std::fs::read_to_string(&sudoers).unwrap(), SUDOERS_TEMPLATE);
        assert_eq!(std::fs::read_to_string(&policy).unwrap(), POLICY_TEMPLATE);
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("0755"));
        assert!(lines[1].contains("0440"));
        assert!(lines[2].contains("0644"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn refuses_existing_dispatcher_or_sudoers_without_force() {
        let root = temp_root("refuse");
        install_under(&root, false, |_| Ok(())).expect("first install");
        let dispatcher = root.join("usr/local/libexec/agentgate-dispatch");
        std::fs::write(&dispatcher, "custom\n").expect("seed");
        let (code, message) =
            install_under(&root, false, |_| Ok(())).expect_err("must refuse dispatcher");
        assert_eq!(code, 2);
        assert!(message.contains("agentgate-dispatch"));
        assert!(message.contains("already exists — pass --force to overwrite"));
        assert_eq!(std::fs::read_to_string(&dispatcher).unwrap(), "custom\n");

        std::fs::remove_file(&dispatcher).unwrap();
        let (code, message) =
            install_under(&root, false, |_| Ok(())).expect_err("must refuse sudoers");
        assert_eq!(code, 2);
        assert!(message.contains("etc/sudoers.d/agentgate"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn existing_policy_is_kept_unless_force_and_force_overwrites() {
        let root = temp_root("policy");
        let policy = root.join("etc/agentgate/policy.conf");
        std::fs::create_dir_all(policy.parent().unwrap()).expect("policy dir");
        std::fs::write(&policy, "restart docker nginx\n").expect("seed policy");

        let lines = install_under(&root, false, |_| Ok(())).expect("install with policy kept");
        assert_eq!(
            std::fs::read_to_string(&policy).unwrap(),
            "restart docker nginx\n"
        );
        assert_eq!(mode(&policy), 0o644);
        assert!(lines.iter().any(|line| line.contains("kept existing")));

        let lines = install_under(&root, true, |_| Ok(())).expect("forced install");
        assert_eq!(std::fs::read_to_string(&policy).unwrap(), POLICY_TEMPLATE);
        assert!(lines.iter().any(|line| line.contains("policy.conf (0644)")));
        assert_eq!(
            std::fs::read_to_string(root.join("etc/sudoers.d/agentgate")).unwrap(),
            SUDOERS_TEMPLATE
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn visudo_failure_writes_nothing() {
        let root = temp_root("visudo");
        let (code, message) = install_under(&root, false, |_| Err("visudo refused: bad".into()))
            .expect_err("invalid sudoers must refuse");
        assert_eq!(code, 9);
        assert!(message.contains("bad"));
        assert!(!root.join("usr/local/libexec/agentgate-dispatch").exists());
        assert!(!root.join("etc/sudoers.d/agentgate").exists());
        assert!(!root.join("etc/agentgate/policy.conf").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn require_root_refuses_non_root() {
        assert!(require_root(0).is_ok());
        let err = require_root(1000).unwrap_err();
        assert!(err.contains("must run as root"), "{err}");
    }

    #[test]
    fn sudoers_template_passes_visudo_when_available() {
        if Command::new("visudo").arg("-V").output().is_err() {
            return;
        }
        let tmp =
            std::env::temp_dir().join(format!("agentgate-visudo-check-{}.tmp", std::process::id()));
        std::fs::write(&tmp, SUDOERS_TEMPLATE).expect("write temp");
        let outcome = run_visudo(&tmp);
        let _ = std::fs::remove_file(&tmp);
        outcome.expect("visudo must accept the sudoers template");
    }
}
