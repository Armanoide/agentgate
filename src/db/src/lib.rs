//! Postgres and Redis adapters for the gateway's stores. DDL and key
//! formats follow the contracts pinned by the domain crate — this crate only
//! serializes I/O.

pub mod approval_redis;
pub mod error;
pub mod grants_redis;
pub mod hosts;
pub mod logs_postgres;

pub use approval_redis::build_approval_store;
pub use grants_redis::build_grant_store;
pub use logs_postgres::build_log_store;
