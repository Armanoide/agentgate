//! Host-key pins: seed the `hosts` table and read pinned keys back. Seeding
//! is once-per-instance (the adapter guards it); the read is per command. The
//! table itself is allocated at boot by [`crate::migrations`].

use domain::config::HostConfig;
use domain::error::CoreError;

pub async fn seed(
    postgres_addr: &str,
    postgres_password: Option<&str>,
    hosts: Vec<HostConfig>,
) -> Result<(), CoreError> {
    // Ssh variant, not LogStore: these feed the ssh executor path, which
    // fails closed as Ssh (contract pinned by its tests).
    let pg = crate::connect(postgres_addr, postgres_password)
        .await
        .map_err(|e| CoreError::Ssh(format!("{e}")))?;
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
    postgres_password: Option<&str>,
    target_host: &str,
) -> Result<Option<String>, CoreError> {
    let pg = crate::connect(postgres_addr, postgres_password)
        .await
        .map_err(|e| CoreError::Ssh(format!("{e}")))?;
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
