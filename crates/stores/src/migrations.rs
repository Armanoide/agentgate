//! Boot-time schema runner: versioned DDL applied in order, one transaction
//! per migration, journalled in `schema_migrations`. The adapters no longer
//! create their own tables — idempotence lives here, in one place, and a
//! failed migration aborts the boot (fail-closed: no half-shaped database).

use domain::config::GatewayConfig;
use domain::error::CoreError;

/// Journal table — created before the loop, `IF NOT EXISTS` so a database
/// shaped by the old inline DDL adopts without touching its data.
const JOURNAL_DDL: &str = "CREATE TABLE IF NOT EXISTS schema_migrations (version int PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())";

/// Nominal migrations, in order: `(name, DDL)`. The name's leading digits are
/// its version. Every statement is `CREATE ... IF NOT EXISTS` — the past
/// Level rename (data surgery, hash-chained rows) stays a manual, disclosed
/// operation and is deliberately absent here.
const MIGRATIONS: &[(&str, &str)] = &[
    (
        "0001_base_schema",
        r#"
CREATE TABLE IF NOT EXISTS decisions (
    id uuid PRIMARY KEY,
    ts timestamptz NOT NULL,
    agent text NOT NULL,
    target_host text NOT NULL,
    family text NOT NULL,
    level text NOT NULL CHECK (level IN ('LSafe','LReview','LDanger')),
    outcome text NOT NULL CHECK (outcome IN ('approved','denied','auto_grant','expired')),
    decided_by text NOT NULL,
    reason text,
    grant_ttl_seconds int,
    request_ref text,
    prev_hash text NOT NULL,
    hash text NOT NULL
);
CREATE TABLE IF NOT EXISTS commands (
    id uuid PRIMARY KEY,
    ts timestamptz NOT NULL,
    agent text NOT NULL,
    target_host text NOT NULL,
    level text NOT NULL CHECK (level IN ('LSafe','LReview','LDanger')),
    family text NOT NULL,
    command_raw text NOT NULL,
    status text NOT NULL CHECK (status IN ('executed','denied','pending','out_of_allowlist')),
    exit_code int,
    decision_id uuid REFERENCES decisions(id),
    prev_hash text NOT NULL,
    hash text NOT NULL
);
CREATE TABLE IF NOT EXISTS hosts (
    host text PRIMARY KEY,
    host_key text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
"#,
    ),
    (
        "0002_users",
        r#"
CREATE TABLE IF NOT EXISTS users (
    id uuid PRIMARY KEY,
    username text NOT NULL UNIQUE,
    password_hash text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
"#,
    ),
];

/// The version is the name's leading digits — `0001_base_schema` is 1.
fn version_of(name: &str) -> Result<i32, CoreError> {
    let digits = name.split('_').next().unwrap();
    digits
        .parse::<i32>()
        .map_err(|e| CoreError::Config(format!("migration {name}: bad version prefix: {e}")))
}

/// Apply every migration newer than the journal's head, in order. Already
/// journalled versions are skipped — a second boot is a no-op read.
pub async fn migrate(config: &GatewayConfig) -> Result<(), CoreError> {
    let mut client =
        crate::connect(&config.postgres_addr, config.postgres_password.as_deref()).await?;
    client
        .batch_execute(JOURNAL_DDL)
        .await
        .map_err(|e| CoreError::LogStore(format!("migration journal: {e}")))?;
    let applied: i32 = client
        .query_one(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            &[],
        )
        .await
        .map_err(|e| CoreError::LogStore(format!("migration journal read: {e}")))?
        .get(0);

    for (name, ddl) in MIGRATIONS {
        let version = version_of(name)?;
        if version <= applied {
            continue;
        }
        // One transaction per migration: DDL and its journal row commit
        // together, so a crash mid-run never leaves an unjournalled table.
        let tx = client
            .transaction()
            .await
            .map_err(|e| CoreError::LogStore(format!("migration {name} begin: {e}")))?;
        tx.batch_execute(ddl)
            .await
            .map_err(|e| CoreError::LogStore(format!("migration {name}: {e}")))?;
        // ON CONFLICT: two gateways may cold-boot the same version at once.
        tx.execute(
            "INSERT INTO schema_migrations (version) VALUES ($1) ON CONFLICT (version) DO NOTHING",
            &[&version],
        )
        .await
        .map_err(|e| CoreError::LogStore(format!("migration {name} journal: {e}")))?;
        tx.commit()
            .await
            .map_err(|e| CoreError::LogStore(format!("migration {name} commit: {e}")))?;
        tracing::info!(version, name, "migration applied");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(addr: &str) -> GatewayConfig {
        GatewayConfig::from_toml(&format!(
            r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "{addr}"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
"#
        ))
        .expect("config must parse")
    }

    #[test]
    fn migrations_are_numbered_in_order_and_shape_every_table() {
        let versions: Vec<i32> = MIGRATIONS
            .iter()
            .map(|(name, _)| version_of(name).expect("version prefix"))
            .collect();
        assert!(versions.windows(2).all(|w| w[0] < w[1]), "{versions:?}");
        let base = MIGRATIONS[0].1;
        for table in ["decisions", "commands", "hosts"] {
            assert!(
                base.contains(&format!("CREATE TABLE IF NOT EXISTS {table}")),
                "0001 must create {table} idempotently"
            );
        }
        assert!(JOURNAL_DDL.contains("CREATE TABLE IF NOT EXISTS schema_migrations"));
    }

    #[tokio::test]
    async fn unreachable_postgres_aborts_the_run() {
        let err = migrate(&config("127.0.0.1:1"))
            .await
            .expect_err("no postgres listening — boot must abort");
        assert!(matches!(err, CoreError::LogStore(_)), "{err}");
    }
}
