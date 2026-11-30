//! Helpers shared by the four subcommands.

use cli::ApproveError;
use std::process::ExitCode;

/// The resolve-scope failure path of approve/deny, in one place: the honest
/// message on stderr and its exit code — `refused:` for a refusal, including
/// the expired and host-key-changed ones, the backend text otherwise.
pub fn report(error: ApproveError) -> ExitCode {
    eprintln!(
        "{}",
        match &error {
            ApproveError::Refused(reason) => format!("refused: {reason}"),
            other => other.message(),
        }
    );
    ExitCode::from(error.exit_code())
}

/// The host key pinned in config for `host` — the caller re-checks the stored
/// request against it. Empty when the host is not pinned.
pub fn current_pin(config: &engine::config::GatewayConfig, host: &str) -> String {
    config
        .hosts
        .iter()
        .find(|h| h.host == host)
        .map(|h| h.host_key.clone())
        .unwrap_or_default()
}

/// Build once, report honestly — a config failure is not an approval success.
pub fn build_store<T: ?Sized>(
    config: &engine::config::GatewayConfig,
    build: impl Fn(&engine::config::GatewayConfig) -> Result<Box<T>, engine::error::CoreError>,
) -> Option<Box<T>> {
    match build(config) {
        Ok(store) => Some(store),
        Err(error) => {
            eprintln!("config error: {error}");
            None
        }
    }
}

/// Flag wins; the env var is the next source; an empty value is missing.
pub fn resolve(flag: Option<String>, env: &str) -> Option<String> {
    flag.or_else(|| std::env::var(env).ok())
        .filter(|value| !value.trim().is_empty())
}

/// Where the gateway daemon reads its config — the staging compose mount.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/agentgate/gateway.toml";

/// Flag wins; then $AGENTGATE_CONFIG; then the default mount. An empty
/// value is missing and falls through.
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
}
