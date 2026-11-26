//! Shared contract for AgentGate: command model, levels, semantic exit codes,
//! classification, policy and forbidden patterns, config, ports (I/O
//! boundaries) and their in-memory fakes. Pure logic — zero I/O.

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
