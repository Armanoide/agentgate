//! Shared contract for AgentGate: command model, levels, semantic exit codes,
//! ports (I/O boundaries) and their in-memory fakes. Pure logic — zero I/O.

pub mod config;
pub mod error;
pub mod fakes;
pub mod forbidden;
pub mod model;
pub mod policy;
pub mod ports;
