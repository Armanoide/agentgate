//! `agentgate-signer` — the enforcement point: a local Unix socket whose one
//! job is signing commands backed by a valid grant in Redis. No TLS, no HTTP,
//! no SSH; the only network it touches is loopback Redis. The signing key
//! never leaves this process, so a compromised gateway can neither forge a
//! signature nor force one without a grant.

mod config;
pub mod error;
mod keys;
mod sign;
mod socket;

pub use config::SignerConfig;
pub use keys::load_signing_key;
pub use sign::{decide_grant, payload, sign_with_key, validate_request};
pub use socket::{healthcheck, run};
