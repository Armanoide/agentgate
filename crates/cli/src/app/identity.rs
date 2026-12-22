//! The `identity` subcommand: generate an agent Ed25519 key locally, or print
//! the host-key discovery steps. The host key belongs to the host and
//! nothing is auto-registered — the operator pastes into `gateway.toml` by hand.

use rand_core::OsRng;
use ssh_key::{Algorithm, LineEnding, PrivateKey};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Errors carry their exit code: usage/refusal 2, I/O failure 9.
type Failure = (u8, String);

pub fn identity(kind: &str, name: &str, force: bool) -> ExitCode {
    let outcome = match kind {
        "agent" => create_agent_key(&keys_dir(), name, force).map(|(print, warning)| {
            if let Some(warning) = warning {
                eprintln!("{warning}");
            }
            print
        }),
        "host" => host_steps(name),
        other => Err((
            2,
            format!("unknown identity kind: {other} — expected agent or host"),
        )),
    };
    match outcome {
        Ok(print) => {
            print!("{print}");
            ExitCode::SUCCESS
        }
        Err((code, message)) => {
            eprintln!("{message}");
            ExitCode::from(code)
        }
    }
}

/// Same home base as the client config — keys live in the per-tool folder,
/// next to config.toml.
fn keys_dir() -> PathBuf {
    client::config::default_home_base()
        .join("agentgate")
        .join("keys")
}

/// Writes `<dir>/<name>` (0600) and `<dir>/<name>.pub` (0644), returns the
/// stdout text and a warning when `--force` overwrote an existing key.
fn create_agent_key(
    dir: &Path,
    name: &str,
    force: bool,
) -> Result<(String, Option<String>), Failure> {
    let name = name.trim();
    if name.is_empty() {
        return Err((
            2,
            "missing agent name — usage: agentgate identity <agent|host> <name>".into(),
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        || name == "."
        || name == ".."
    {
        return Err((
            2,
            "invalid agent name — letters, digits, '.', '_', '-' only".into(),
        ));
    }
    if let Err(error) = std::fs::create_dir_all(dir) {
        return Err((9, format!("create {}: {error}", dir.display())));
    }
    let path = dir.join(name);
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)
        .map_err(|e| (9, format!("keygen: {e}")))?;
    let pem = key
        .to_openssh(LineEnding::LF)
        .map_err(|e| (9, format!("encode key: {e}")))?;
    let mut public = key.public_key().clone();
    public.set_comment(name);
    let pub_line = public
        .to_openssh()
        .map_err(|e| (9, format!("encode public key: {e}")))?;

    let overwrote = path.exists();
    // create_new refuses an existing file atomically; --force writes tmp+rename. A crash on the fresh path may leave a partial file.
    let written = if force {
        let tmp = path.with_file_name(format!(".{name}.tmp"));
        let _ = std::fs::remove_file(&tmp);
        open_key(&tmp)
            .and_then(|mut file| file.write_all(pem.as_bytes()))
            .and_then(|_| std::fs::rename(&tmp, &path))
            .map_err(|error| {
                let _ = std::fs::remove_file(&tmp);
                (9, format!("write {}: {error}", path.display()))
            })
    } else {
        open_key(&path)
            .and_then(|mut file| file.write_all(pem.as_bytes()))
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    (
                        2,
                        format!(
                            "{} already exists — pass --force to overwrite",
                            path.display()
                        ),
                    )
                } else {
                    let _ = std::fs::remove_file(&path);
                    (9, format!("write {}: {error}", path.display()))
                }
            })
    };
    written?;
    if let Err(error) = write_pub(&dir.join(format!("{name}.pub")), &pub_line) {
        return Err((
            9,
            format!(
                "write {}: {error}",
                dir.join(format!("{name}.pub")).display()
            ),
        ));
    }
    let print = format!(
        "agent key ready: {} (owner-only, 600)\n\npublic key (paste into gateway.toml [[agents]]):\n{pub_line}\n\nsnippet (paste into gateway.toml):\nname = \"{name}\"\npublic_key = \"{pub_line}\"\n",
        path.display()
    );
    Ok((
        print,
        overwrote.then(|| {
            "warning: overwritten existing key — gateway.toml registration is stale".to_string()
        }),
    ))
}

fn open_key(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn write_pub(path: &Path, pub_line: &str) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o644);
    }
    options
        .open(path)?
        .write_all(format!("{pub_line}\n").as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // the open mode is ignored on an existing file — settle 0644 after overwrite
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))?;
    }
    Ok(())
}

fn host_steps(host: &str) -> Result<String, Failure> {
    let host = host.trim();
    if host.is_empty() {
        return Err((
            2,
            "missing host — usage: agentgate identity host <host>".into(),
        ));
    }
    Ok(format!(
        "host identity — the host key belongs to the host, not to the CLI.\ndiscover it:\n  ssh-keyscan {host}\n\nthen add to gateway.toml:\nhost = \"{host}\"\nhost_key = \"ssh-ed25519 <REPLACE_WITH_DISCOVERED_KEY> {host}\"\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("agentgate-identity-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[cfg(unix)]
    #[test]
    fn agent_key_is_owner_only_and_pub_matches_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("agent");
        let (print, warning) = create_agent_key(&dir, "agent1", false).expect("keygen");
        assert!(warning.is_none());
        let path = dir.join("agent1");
        assert_eq!(
            std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(dir.join("agent1.pub"))
                .expect("pub meta")
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        let pub_content = std::fs::read_to_string(dir.join("agent1.pub")).expect("pub");
        let key =
            PrivateKey::from_openssh(std::fs::read_to_string(&path).expect("key")).expect("parse");
        let pub_line = pub_content.trim_end();
        // The PEM does not carry the comment — compare material, then the name.
        let parsed = ssh_key::PublicKey::from_openssh(pub_line).expect("parse pub");
        assert_eq!(parsed.key_data(), key.public_key().key_data());
        assert_eq!(parsed.comment(), "agent1");
        assert!(pub_line.starts_with("ssh-ed25519 "));
        assert!(print.contains(&format!("name = \"{h}\"", h = "agent1")));
        assert!(print.contains(&format!("public_key = \"{pub_line}\"")));
        assert!(!print.contains("PRIVATE KEY"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn existing_key_without_force_exits_two_and_keeps_file() {
        let dir = temp_dir("refuse");
        create_agent_key(&dir, "agent1", false).expect("first keygen");
        let before = std::fs::read(dir.join("agent1")).expect("read");
        let (code, message) = create_agent_key(&dir, "agent1", false).expect_err("must refuse");
        assert_eq!(code, 2);
        assert!(message.contains("already exists — pass --force to overwrite"));
        assert_eq!(
            std::fs::read(dir.join("agent1")).expect("read after"),
            before
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn force_rewrites_key_and_warns_stale() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("force");
        create_agent_key(&dir, "agent1", false).expect("first keygen");
        let before = std::fs::read(dir.join("agent1")).expect("read");
        let (_, warning) = create_agent_key(&dir, "agent1", true).expect("force keygen");
        assert_eq!(
            warning.expect("stale warning"),
            "warning: overwritten existing key — gateway.toml registration is stale"
        );
        assert_ne!(
            std::fs::read(dir.join("agent1")).expect("read after"),
            before
        );
        let pub_content = std::fs::read_to_string(dir.join("agent1.pub")).expect("pub");
        let new_key =
            PrivateKey::from_openssh(std::fs::read_to_string(dir.join("agent1")).expect("key"))
                .expect("parse");
        let parsed = ssh_key::PublicKey::from_openssh(pub_content.trim_end()).expect("parse pub");
        assert_eq!(parsed.key_data(), new_key.public_key().key_data());
        assert_eq!(
            std::fs::metadata(dir.join("agent1"))
                .expect("meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(!dir.join("agent1.tmp").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_print_carries_keyscan_and_snippet() {
        let print = host_steps("host1").expect("host steps");
        assert!(print.contains("ssh-keyscan host1"));
        assert!(print.contains("host = \"host1\""));
        assert!(print.contains("host_key = \"ssh-ed25519 <REPLACE_WITH_DISCOVERED_KEY> host1\""));
    }

    #[test]
    fn empty_name_or_host_and_unknown_kind_exit_two() {
        assert_eq!(identity("agent", "   ", false), ExitCode::from(2));
        assert_eq!(identity("host", "   ", false), ExitCode::from(2));
        assert_eq!(identity("nope", "x", false), ExitCode::from(2));
    }

    #[test]
    fn keys_dir_follows_xdg_config_home() {
        let dir = temp_dir("xdg");
        std::env::set_var("XDG_CONFIG_HOME", &dir);
        assert_eq!(keys_dir(), dir.join("agentgate").join("keys"));
        std::env::remove_var("XDG_CONFIG_HOME");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_name_exits_two() {
        let dir = temp_dir("badname");
        for name in ["../x", "a/b", ".", ".."] {
            let (code, _) = create_agent_key(&dir, name, false).expect_err("must refuse");
            assert_eq!(code, 2, "{name} must be refused");
        }
        assert!(std::fs::read_dir(&dir).expect("read dir").next().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn force_overwrite_survives_tmp_error() {
        let dir = temp_dir("tmperr");
        create_agent_key(&dir, "agent1", false).expect("first keygen");
        let before = std::fs::read(dir.join("agent1")).expect("read");
        std::fs::create_dir(dir.join(".agent1.tmp")).expect("tmp dir");
        let (code, _) =
            create_agent_key(&dir, "agent1", true).expect_err("tmp collision must fail");
        assert_eq!(code, 9);
        assert_eq!(
            std::fs::read(dir.join("agent1")).expect("read after"),
            before
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
