//! The approve/deny error surface — the CLI maps it to exit codes.

use engine::error::CoreError;

#[derive(Debug)]
pub enum ApproveError {
    /// No open request — refuse, never place a grant for a scope never asked.
    Refused(&'static str),
    /// Backend failure — the CLI reports honestly. A grant may already be
    /// placed when the decision journal failed; the caller must not hide it.
    Store(CoreError),
    /// Bad config or arguments — the CLI refuses to run.
    Usage(String),
}

impl ApproveError {
    pub fn exit_code(&self) -> u8 {
        match self {
            ApproveError::Refused(_) => 6,
            ApproveError::Usage(_) => 2,
            ApproveError::Store(_) => 9,
        }
    }

    pub fn message(&self) -> String {
        match self {
            ApproveError::Refused(reason) => reason.to_string(),
            ApproveError::Usage(reason) => reason.clone(),
            ApproveError::Store(e) => format!("backend error: {e}"),
        }
    }
}
