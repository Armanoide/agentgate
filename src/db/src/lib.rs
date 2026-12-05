//! Postgres and Redis adapters for the gateway's stores. DDL and key
//! formats follow the contracts pinned by the domain crate — this crate only
//! serializes I/O.

pub mod accounts;
pub mod approval_redis;
pub mod error;
pub mod grants_redis;
pub mod hosts;
pub mod logs_postgres;
pub mod migrations;

pub use accounts::{build_session_store, build_user_store};
pub use approval_redis::build_approval_store;
pub use grants_redis::build_grant_store;
pub use logs_postgres::build_log_store;
pub use migrations::migrate;

use domain::error::CoreError;
use std::time::Duration;

/// Reconnect-per-op is deliberate: a connection outliving a Postgres restart poisons every call.
pub(crate) async fn connect(postgres_addr: &str) -> Result<tokio_postgres::Client, CoreError> {
    let url = format!("postgres://agentgate@{postgres_addr}/agentgate");
    let mut config = url
        .parse::<tokio_postgres::Config>()
        .map_err(|e| CoreError::LogStore(format!("postgres addr {postgres_addr}: {e}")))?;
    // Bounded: a black-holed Postgres must not hang boot or the authorization path.
    config.connect_timeout(Duration::from_secs(2));
    let (client, connection) = config
        .connect(tokio_postgres::NoTls)
        .await
        .map_err(|e| CoreError::LogStore(format!("postgres connect {postgres_addr}: {e}")))?;
    // The client is inert unless its connection task is driven.
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            tracing::warn!("postgres connection closed: {e}");
        }
    });
    Ok(client)
}
