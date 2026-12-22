//! Shared contract for AgentGate: command model, levels, semantic exit codes,
//! classification, policy and forbidden patterns, config and output redaction.
//! Pure logic — zero I/O, zero ports.

pub mod classification;
pub mod config;
pub mod error;
pub mod forbidden;
pub mod grant;
pub mod hash_chain;
pub mod model;
pub mod policy;
pub mod redact;
pub mod request;
pub mod wire;
