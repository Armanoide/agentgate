//! Typed errors for the shared contract (`thiserror`); `anyhow` is reserved
//! for binary `main()` boundaries.

/// Errors surfaced by core logic and by every port implementation.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("invalid config: {0}")]
    Config(String),
    #[error("creds provider error: {0}")]
    Creds(String),
    #[error("grant store error: {0}")]
    GrantStore(String),
    #[error("request store error: {0}")]
    RequestStore(String),
    #[error("log store error: {0}")]
    LogStore(String),
    #[error("signer error: {0}")]
    Signer(String),
    #[error("ssh error: {0}")]
    Ssh(String),
}
