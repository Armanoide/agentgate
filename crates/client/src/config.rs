//! Client config resolution — flag > env > file, per value. The client and
//! the MCP front read their own small TOML; the gateway's `gateway.toml` is
//! serve-only and never read here.

use serde::Deserialize;
use std::path::{Path, PathBuf};

use crate::error::ClientError;

/// Everything a client front needs to reach the gateway.
#[derive(Debug)]
pub struct ClientConfig {
    pub gateway_url: String,
    pub agent_key: String,
    pub gateway_ca: Option<String>,
}

#[derive(Default, Deserialize)]
struct FileConfig {
    gateway_url: Option<String>,
    agent_key: Option<String>,
    gateway_ca: Option<String>,
}

fn nonempty(value: Option<String>) -> Option<String> {
    value
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// One value: flag wins, then env, then file. An empty value is missing —
/// from any source, including the TOML file (an empty `gateway_url = ""` is
/// not a value).
fn resolve_value(flag: Option<&str>, env: Option<String>, file: Option<String>) -> Option<String> {
    nonempty(flag.map(str::to_string))
        .or_else(|| nonempty(env))
        .or_else(|| nonempty(file))
}

/// The operator token from $AGENTGATE_OPERATOR_TOKEN_FILE — missing, unreadable
/// or empty refuses honestly.
pub fn read_operator_token() -> Result<String, String> {
    let path = std::env::var("AGENTGATE_OPERATOR_TOKEN_FILE").ok();
    read_operator_token_from_env(path.as_deref())
}

fn read_operator_token_from_env(path: Option<&str>) -> Result<String, String> {
    let Some(path) = path.map(str::trim).filter(|p| !p.is_empty()) else {
        return Err("missing operator token file: set $AGENTGATE_OPERATOR_TOKEN_FILE".into());
    };
    read_operator_token_file(path)
}

fn read_operator_token_file(path: &str) -> Result<String, String> {
    let token = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read operator token file {path}: {e}"))?;
    let token = token.trim();
    if token.is_empty() {
        return Err(format!("operator token file {path} is empty"));
    }
    Ok(token.to_string())
}

/// Unix seconds for a signed body — the gateway's freshness window judges it.
/// Shared by every front (CLI, MCP) so the epoch read lives in exactly one place.
pub fn now_ts() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The config file's default location — XDG-ish on unix, %APPDATA% on
/// Windows. Pure so the fallback chain is testable without process env.
fn config_path_from(flag: Option<&str>, env: Option<&str>, home_base: PathBuf) -> PathBuf {
    nonempty(flag.map(str::to_string))
        .or_else(|| nonempty(env.map(str::to_string)))
        .map(PathBuf::from)
        .unwrap_or_else(|| home_base.join("agentgate").join("config.toml"))
}

pub fn default_home_base() -> PathBuf {
    #[cfg(windows)]
    let base = std::env::var_os("APPDATA").map(PathBuf::from);
    #[cfg(not(windows))]
    let base = nonempty(std::env::var("XDG_CONFIG_HOME").ok())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")));
    base.unwrap_or_default()
}

fn read_file_config(config_flag: Option<&str>) -> Result<(PathBuf, FileConfig), ClientError> {
    let path = config_path_from(
        config_flag,
        std::env::var("AGENTGATE_CONFIG").ok().as_deref(),
        default_home_base(),
    );
    let file = match std::fs::read_to_string(&path) {
        Ok(text) => toml::from_str::<FileConfig>(&text)
            .map_err(|e| ClientError::Usage(format!("config file {}: {e}", path.display())))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => FileConfig::default(),
        Err(e) => {
            return Err(ClientError::Usage(format!(
                "config file {}: {e}",
                path.display()
            )))
        }
    };
    Ok((path, file))
}

fn resolve_gateway(
    gateway_flag: Option<&str>,
    path: &Path,
    file: &FileConfig,
) -> Result<String, ClientError> {
    resolve_value(
        gateway_flag,
        std::env::var("AGENTGATE_GATEWAY_URL").ok(),
        file.gateway_url.clone(),
    )
    .ok_or_else(|| {
        ClientError::Usage(format!(
            "missing gateway URL — pass --gateway, set $AGENTGATE_GATEWAY_URL or add gateway_url to {}",
            path.display()
        ))
    })
}

/// Resolve the client's connection values: flag > env > file, per value.
/// A missing config file is not an error — only `gateway_url` and
/// `agent_key` are required, from any of the three sources.
pub fn resolve_client_config(
    config_flag: Option<&str>,
    gateway_flag: Option<&str>,
    agent_key_flag: Option<&str>,
    gateway_ca_flag: Option<&str>,
) -> Result<ClientConfig, ClientError> {
    let (path, file) = read_file_config(config_flag)?;
    let gateway_url = resolve_gateway(gateway_flag, &path, &file)?;
    let agent_key = resolve_value(
        agent_key_flag,
        std::env::var("AGENTGATE_AGENT_KEY").ok(),
        file.agent_key,
    )
    .ok_or_else(|| {
        ClientError::Usage(format!(
            "missing agent key — pass --agent-key, set $AGENTGATE_AGENT_KEY or add agent_key to {}",
            path.display()
        ))
    })?;
    let gateway_ca = resolve_value(
        gateway_ca_flag,
        std::env::var("AGENTGATE_GATEWAY_CA").ok(),
        file.gateway_ca,
    );

    Ok(ClientConfig {
        gateway_url,
        agent_key,
        gateway_ca,
    })
}

/// Gateway URL and CA for operator commands that never sign — same
/// flag > env > file chain, no agent key required.
pub fn resolve_gateway_config(
    config_flag: Option<&str>,
    gateway_flag: Option<&str>,
    gateway_ca_flag: Option<&str>,
) -> Result<(String, Option<String>), ClientError> {
    let (path, file) = read_file_config(config_flag)?;
    let gateway_url = resolve_gateway(gateway_flag, &path, &file)?;
    let gateway_ca = resolve_value(
        gateway_ca_flag,
        std::env::var("AGENTGATE_GATEWAY_CA").ok(),
        file.gateway_ca,
    );
    Ok((gateway_url, gateway_ca))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_beats_env_beats_file_per_value() {
        assert_eq!(
            resolve_value(Some("/flag"), Some("/env".into()), Some("/file".into())).as_deref(),
            Some("/flag")
        );
        assert_eq!(
            resolve_value(None, Some("/env".into()), Some("/file".into())).as_deref(),
            Some("/env")
        );
        assert_eq!(
            resolve_value(Some("  "), None, Some("/file".into())).as_deref(),
            Some("/file"),
            "an empty flag is missing"
        );
        assert_eq!(
            resolve_value(None, None, Some("/file".into())).as_deref(),
            Some("/file")
        );
        assert_eq!(resolve_value(None, None, None), None);
    }

    #[test]
    fn empty_file_value_is_missing() {
        // an empty TOML value is not a value — it must fall through, not win
        assert_eq!(resolve_value(None, None, Some(String::new())), None);
        assert_eq!(resolve_value(None, None, Some("   ".into())), None);
    }

    #[test]
    fn config_path_flag_beats_env_beats_default_base() {
        let base = PathBuf::from("/home/ops/.config");
        assert_eq!(
            config_path_from(Some("/flag.toml"), Some("/env.toml"), base.clone()),
            PathBuf::from("/flag.toml")
        );
        assert_eq!(
            config_path_from(Some("  "), Some("/env.toml"), base.clone()),
            PathBuf::from("/env.toml")
        );
        assert_eq!(
            config_path_from(None, None, base.clone()),
            PathBuf::from("/home/ops/.config/agentgate/config.toml")
        );
    }

    fn temp_file(content: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "agentgate-client-config-{}-{}.toml",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::write(&path, content).expect("write temp config");
        path
    }

    #[test]
    fn file_supplies_all_three_values() {
        let path = temp_file(
            r#"gateway_url = "https://gw:8443"
agent_key = "/home/ops/key"
gateway_ca = "/etc/ca.pem"
"#,
        );
        let config = resolve_client_config(Some(path.to_str().unwrap()), None, None, None)
            .expect("file carries everything");
        assert_eq!(config.gateway_url, "https://gw:8443");
        assert_eq!(config.agent_key, "/home/ops/key");
        assert_eq!(config.gateway_ca.as_deref(), Some("/etc/ca.pem"));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn flag_beats_file_values() {
        let path = temp_file(
            r#"gateway_url = "https://file:8443"
agent_key = "/home/ops/key"
"#,
        );
        let config = resolve_client_config(
            Some(path.to_str().unwrap()),
            Some("https://flag:8443"),
            None,
            None,
        )
        .expect("flag + file");
        assert_eq!(config.gateway_url, "https://flag:8443");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn empty_file_value_is_a_usage_error_not_an_empty_url() {
        // gateway_url = "" in the file is missing, not a blank-but-present URL
        let path = temp_file("gateway_url = \"\"\nagent_key = \"/home/ops/key\"\n");
        let err = resolve_client_config(Some(path.to_str().unwrap()), None, None, None)
            .expect_err("empty gateway_url in the file must be missing");
        assert!(matches!(err, ClientError::Usage(_)));
        assert!(err.to_string().contains("gateway URL"), "{err}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn missing_required_value_is_a_usage_error_naming_the_sources() {
        let path = temp_file("gateway_url = \"https://gw:8443\"\n");
        let err = resolve_client_config(Some(path.to_str().unwrap()), None, None, None)
            .expect_err("no agent_key anywhere — usage");
        assert!(matches!(err, ClientError::Usage(_)));
        assert!(err.to_string().contains("agent_key"), "{err}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn missing_file_is_not_an_error_when_env_carries_the_values() {
        // no file at this path — the flags still resolve (env untouched here)
        let config = resolve_client_config(
            Some("/nonexistent/agentgate-client.toml"),
            Some("https://gw:8443"),
            Some("/home/ops/key"),
            None,
        )
        .expect("missing file is fine");
        assert_eq!(config.gateway_url, "https://gw:8443");
        assert_eq!(config.gateway_ca, None);
    }

    #[test]
    fn malformed_toml_is_a_usage_error() {
        let path = temp_file("gateway_url =");
        let err = resolve_client_config(Some(path.to_str().unwrap()), None, None, None)
            .expect_err("bad toml must fail");
        assert!(err.to_string().contains("config file"), "{err}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn gateway_config_resolves_without_agent_key() {
        let path = temp_file("gateway_url = \"https://gw:8443\"\ngateway_ca = \"/etc/ca.pem\"\n");
        let (url, ca) =
            resolve_gateway_config(Some(path.to_str().unwrap()), None, None).expect("resolves");
        assert_eq!(url, "https://gw:8443");
        assert_eq!(ca.as_deref(), Some("/etc/ca.pem"));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn operator_token_reads_and_trims() {
        let path = temp_file("  secret-token\n");
        assert_eq!(
            read_operator_token_file(path.to_str().unwrap()),
            Ok("secret-token".into())
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn operator_token_refuses_missing_empty_and_unreadable() {
        assert_eq!(
            read_operator_token_from_env(None),
            Err("missing operator token file: set $AGENTGATE_OPERATOR_TOKEN_FILE".into())
        );
        assert_eq!(
            read_operator_token_from_env(Some("  ")),
            Err("missing operator token file: set $AGENTGATE_OPERATOR_TOKEN_FILE".into())
        );

        let missing = std::env::temp_dir().join(format!(
            "agentgate-client-token-missing-{}.txt",
            std::process::id()
        ));
        let err = read_operator_token_file(missing.to_str().unwrap()).expect_err("missing");
        assert!(err.contains("cannot read operator token file"), "{err}");

        // a directory is not readable as text — proves the unreadable path
        let dir = std::env::temp_dir();
        let err = read_operator_token_file(dir.to_str().unwrap()).expect_err("unreadable");
        assert!(err.contains("cannot read operator token file"), "{err}");

        let empty = temp_file(" \n");
        let err = read_operator_token_file(empty.to_str().unwrap()).expect_err("empty");
        assert!(err.contains("is empty"), "{err}");
        std::fs::remove_file(empty).unwrap();
    }
}
