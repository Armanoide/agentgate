//! Host-key pins: seed the `hosts` table and read pinned keys back. Seeding
//! is once-per-instance (the adapter guards it); the read is per command.

use engine::config::HostConfig;
use engine::error::CoreError;
use std::time::Duration;

const DDL: &str = r#"
CREATE TABLE IF NOT EXISTS hosts (
    host text PRIMARY KEY,
    host_key text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
"#;

/// One fresh connection per op — reconnect-per-op is deliberate: a
/// connection that outlives a Postgres restart would poison every call.
async fn connect(postgres_addr: &str) -> Result<tokio_postgres::Client, CoreError> {
    let url = format!("postgres://agentgate@{postgres_addr}/agentgate");
    let mut config = url
        .parse::<tokio_postgres::Config>()
        .map_err(|e| CoreError::Ssh(format!("postgres addr {postgres_addr}: {e}")))?;
    // Bounded: a black-holed Postgres must not hang the execution path.
    config.connect_timeout(Duration::from_secs(2));
    let (client, connection) = config
        .connect(tokio_postgres::NoTls)
        .await
        .map_err(|e| CoreError::Ssh(format!("postgres connect {postgres_addr}: {e}")))?;
    // The client is inert unless its connection task is driven.
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            tracing::warn!("postgres connection closed: {e}");
        }
    });
    Ok(client)
}

pub async fn seed(postgres_addr: &str, hosts: Vec<HostConfig>) -> Result<(), CoreError> {
    let pg = connect(postgres_addr).await?;
    pg.batch_execute(DDL)
        .await
        .map_err(|e| CoreError::Ssh(format!("hosts schema: {e}")))?;
    for host in &hosts {
        pg.execute(
            "INSERT INTO hosts (host, host_key) VALUES ($1, $2) \
             ON CONFLICT (host) DO UPDATE SET host_key = EXCLUDED.host_key, updated_at = now()",
            &[&host.host, &host.host_key],
        )
        .await
        .map_err(|e| CoreError::Ssh(format!("hosts seed {}: {e}", host.host)))?;
    }
    // shortcut: no DELETE at runtime — the prune is a boot-time
    // operation. An empty config would silently leave stale pins here until
    // then, by design.
    Ok(())
}

pub async fn pinned_host_key(
    postgres_addr: &str,
    target_host: &str,
) -> Result<Option<String>, CoreError> {
    let pg = connect(postgres_addr).await?;
    let pinned: Option<String> = pg
        .query_opt(
            "SELECT host_key FROM hosts WHERE host = $1",
            &[&target_host],
        )
        .await
        .map_err(|e| CoreError::Ssh(format!("pinned key lookup {target_host}: {e}")))?
        .map(|row| row.get(0));
    Ok(pinned)
}
