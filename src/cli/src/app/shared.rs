//! Helpers shared by the subcommands.

use std::time::{SystemTime, UNIX_EPOCH};

/// Where the gateway daemon reads its config — the staging compose mount.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/agentgate/gateway.toml";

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

/// The operator is the human who approved — resolved from $USER, never
/// hardcoded. Missing or empty: refuse honestly (caller exits 2).
pub fn decided_by() -> Option<String> {
    match std::env::var("USER") {
        Ok(user) if !user.trim().is_empty() => Some(user.trim().to_string()),
        _ => {
            eprintln!("missing operator identity: set $USER");
            None
        }
    }
}

/// Unix seconds for the signed decision body — the gateway's freshness window
/// judges it.
pub fn now_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn now_ts_is_a_plausible_epoch() {
        // 2024-01-01 — anything older means the clock read failed
        assert!(now_ts() > 1_700_000_000);
    }
}
