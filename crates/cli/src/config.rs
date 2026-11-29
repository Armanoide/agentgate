//! Config loading for the CLI — usage errors (missing file, bad parse).

use engine::config::GatewayConfig;

use crate::error::ApproveError;

/// Load the TOML config — usage errors (missing file, bad parse).
pub fn load_config(path: &str) -> Result<GatewayConfig, ApproveError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| ApproveError::Usage(format!("config file {path}: {e}")))?;
    GatewayConfig::from_toml(&text)
        .map_err(|e| ApproveError::Usage(format!("config file {path}: {e}")))
}
