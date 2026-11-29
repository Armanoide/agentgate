//! Helpers shared by the four subcommands.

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
