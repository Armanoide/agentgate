//! I/O adapters for the gateway ports. Core defines the ports; the gateway
//! crate holds the vault, ssh and socket backends (logs/grants/hosts live
//! in the db crate).
//!
//! Library only — `agentgate serve` boots it via [`run::run`].

pub mod api;
pub mod auth;
pub mod creds_openbao;
pub mod error;
pub mod jobs;
pub mod run;
pub mod signer_client;
pub mod targets_ssh;

pub use creds_openbao::build_creds_provider;
pub use run::run;
pub use signer_client::build_signer_client;
pub use targets_ssh::build_target_executor;
