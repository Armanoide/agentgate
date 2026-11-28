//! I/O adapters for the gateway ports. Core defines the ports; every concrete
//! backend (vault, redis, postgres, ssh) lives here.

pub mod api;
pub mod approval_redis;
pub mod auth;
pub mod creds_openbao;
pub mod grants_redis;
pub mod logs_postgres;
pub mod signer_client;
pub mod targets_ssh;

pub use approval_redis::build_approval_store;
pub use creds_openbao::build_creds_provider;
pub use grants_redis::build_grant_store;
pub use logs_postgres::build_log_store;
pub use signer_client::build_signer_client;
pub use targets_ssh::build_target_executor;
