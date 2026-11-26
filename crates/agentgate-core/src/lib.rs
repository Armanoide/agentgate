//! Shared contract for AgentGate: command model, levels, semantic exit codes,
//! ports (I/O boundaries) and their in-memory fakes. Pure logic — zero I/O
//! services (ADR 0010).

pub mod config;
pub mod error;
pub mod fakes;
pub mod model;
pub mod ports;
