//! Helpers shared by the subcommands.

use client::{read_operator_token, DecisionResponse};
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::ExitCode;

/// Where the gateway daemon reads its config — the staging compose mount.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/agentgate/gateway.toml";

/// The gateway's wire code for a backend store failure — the decision was
/// refused because a store could not be reached; nothing was reliably placed,
/// a grant may already be live if the journal or delete failed after it.
const STORE_FAILURE_CODE: i32 = 9;

/// Flag wins; then $AGENTGATE_CONFIG; then the default mount. An empty
/// value is missing and falls through. Serve-only — clients resolve their
/// own config through `client::resolve_client_config`.
pub fn resolve_config(flag: Option<&str>) -> String {
    resolve_config_from(flag, std::env::var("AGENTGATE_CONFIG").ok().as_deref())
}

fn resolve_config_from(flag: Option<&str>, env_var: Option<&str>) -> String {
    flag.filter(|value| !value.trim().is_empty())
        .or_else(|| env_var.filter(|value| !value.trim().is_empty()))
        .unwrap_or(DEFAULT_CONFIG_PATH)
        .to_string()
}

pub fn require_root(action: &str, euid: u32) -> Result<(), String> {
    if euid == 0 {
        Ok(())
    } else {
        Err(format!("{action} must run as root (current euid {euid})"))
    }
}

pub fn atomic_write(path: &Path, content: &str, mode: Option<u32>) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = parent.join(format!(".{name}.tmp.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    if let Some(mode) = mode {
        options.mode(mode);
    }
    let written = options.open(&tmp).and_then(|mut file| {
        file.write_all(content.as_bytes())?;
        file.sync_all()
    });
    if let Err(error) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(error);
    }
    if let Err(error) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(error);
    }
    Ok(())
}

/// Advisory identity from $USER — the gateway overrides `decided_by` with its
/// configured `operator_name`. Missing or empty: refuse honestly (caller exits 2).
pub fn decided_by() -> Option<String> {
    match std::env::var("USER") {
        Ok(user) if !user.trim().is_empty() => Some(user.trim().to_string()),
        _ => {
            eprintln!("missing operator identity: set $USER");
            None
        }
    }
}

/// The operator token from $AGENTGATE_OPERATOR_TOKEN_FILE — missing, unreadable
/// or empty refuses honestly (caller exits 2).
pub fn operator_token() -> Option<String> {
    match read_operator_token() {
        Ok(token) => Some(token),
        Err(message) => {
            eprintln!("{message}");
            None
        }
    }
}

/// The gateway's honest answer, mapped to exit codes — shared by approve and
/// deny; the only difference is the success statut and how it prints. A store
/// failure (`code_retour` 9) exits 9 and warns that a grant may be live —
/// nothing was reliably placed; any other refusal exits 6 with the reason on
/// stderr. An unexpected statut is an honest error, never a guess.
pub fn submit_decision(
    response: &DecisionResponse,
    success_statut: &str,
    on_success: impl FnOnce(&DecisionResponse),
) -> ExitCode {
    if response.statut == success_statut {
        on_success(response);
        return ExitCode::SUCCESS;
    }
    let raison = response.raison.clone().unwrap_or_default();
    match response.statut.as_str() {
        "expired" => {
            eprintln!("refused: {raison}");
            ExitCode::from(6)
        }
        "refused" => {
            eprintln!("refused: {raison}");
            if response.code_retour == STORE_FAILURE_CODE {
                eprintln!("warning: a grant may be live — check/revoke stores");
                ExitCode::from(9)
            } else {
                ExitCode::from(6)
            }
        }
        other => {
            eprintln!("unexpected gateway statut: {other}");
            ExitCode::from(9)
        }
    }
}

#[cfg(test)]
pub fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn require_root_refuses_non_root() {
        assert!(require_root("target install", 0).is_ok());
        let err = require_root("target install", 1000).unwrap_err();
        assert!(err.contains("target install must run as root"), "{err}");
        let err = require_root("policy apply", 1000).unwrap_err();
        assert!(err.contains("policy apply must run as root"), "{err}");
    }

    #[test]
    fn flag_wins_over_env_even_when_env_differs() {
        assert_eq!(
            resolve_config_from(Some("/flag.toml"), Some("/env.toml")),
            "/flag.toml"
        );
    }

    #[test]
    fn empty_flag_falls_to_env() {
        assert_eq!(
            resolve_config_from(Some("   "), Some("/env.toml")),
            "/env.toml"
        );
    }

    #[test]
    fn empty_env_falls_to_default() {
        assert_eq!(resolve_config_from(None, Some("   ")), DEFAULT_CONFIG_PATH);
    }

    #[test]
    fn nothing_set_falls_to_default_mount() {
        assert_eq!(
            resolve_config_from(None, None),
            "/etc/agentgate/gateway.toml"
        );
    }

    #[test]
    fn submit_decision_success_prints_and_exits_zero() {
        let granted = DecisionResponse {
            statut: "granted".into(),
            raison: None,
            code_retour: 0,
        };
        let mut printed = String::new();
        let code = submit_decision(&granted, "granted", |_| printed = "approved".into());
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(printed, "approved");
    }

    #[test]
    fn submit_decision_store_failure_exits_nine() {
        let refused = DecisionResponse {
            statut: "refused".into(),
            raison: Some("backend error: redis down".into()),
            code_retour: 9,
        };
        assert_eq!(
            submit_decision(&refused, "granted", |_| ()),
            ExitCode::from(9)
        );
    }

    #[test]
    fn submit_decision_plain_refusal_and_expired_exit_six() {
        let refused = DecisionResponse {
            statut: "refused".into(),
            raison: Some("no open request".into()),
            code_retour: 6,
        };
        assert_eq!(
            submit_decision(&refused, "granted", |_| ()),
            ExitCode::from(6)
        );
        let expired = DecisionResponse {
            statut: "expired".into(),
            raison: Some("request expired — resubmit the command".into()),
            code_retour: 6,
        };
        assert_eq!(
            submit_decision(&expired, "granted", |_| ()),
            ExitCode::from(6)
        );
    }

    #[test]
    fn submit_decision_unexpected_statut_exits_nine() {
        let odd = DecisionResponse {
            statut: "banana".into(),
            raison: None,
            code_retour: 0,
        };
        assert_eq!(submit_decision(&odd, "granted", |_| ()), ExitCode::from(9));
    }
}
