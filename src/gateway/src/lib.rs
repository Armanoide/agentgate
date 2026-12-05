//! I/O adapters for the gateway ports. Core defines the ports; the gateway
//! crate holds the vault, ssh and socket backends (logs/grants/hosts live
//! in the db crate).
//!
//! Library only — `agentgate serve` boots it via [`http_server::run`]
//! (router assembly and TLS bind live in http_server.rs).

pub mod api;
pub mod auth;
pub mod console;
pub mod creds_openbao;
pub mod error;
pub mod http_server;
pub mod jobs;
pub mod signer_client;
pub mod targets_ssh;
pub(crate) mod wire;

pub use creds_openbao::build_creds_provider;
pub use http_server::run;
pub use signer_client::build_signer_client;
pub use targets_ssh::build_target_executor;
