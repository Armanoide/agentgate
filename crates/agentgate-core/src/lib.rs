//! Shared contract for AgentGate: command model, levels, semantic exit codes,
//! classification, policy and forbidden patterns, config, ports (I/O
//! boundaries), their in-memory fakes and output redaction. Pure logic — zero I/O.

pub mod classification;
pub mod config;
pub mod error;
pub mod fakes;
pub mod forbidden;
pub mod grant;
pub mod hash_chain;
pub mod model;
pub mod policy;
pub mod ports;
pub mod redact;
