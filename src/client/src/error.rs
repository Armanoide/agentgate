//! Fail-closed errors: usage means the caller is wrong (exit 2), connexion means
//! the gateway could not be reached or answered honestly (exit 9).

use std::fmt;

#[derive(Debug)]
pub enum ClientError {
    Usage(String),
    Connexion(String),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::Usage(msg) | ClientError::Connexion(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for ClientError {}
