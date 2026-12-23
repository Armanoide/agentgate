use application::ports::UserStore;
use async_trait::async_trait;
use domain::config::{parse_host_port, GatewayConfig};
use domain::error::CoreError;
use uuid::Uuid;

pub struct PostgresUserStore {
    addr: String,
    password: Option<String>,
}

impl PostgresUserStore {
    /// `postgres_addr` is a bare host:port — construction does no I/O, it
    /// only proves the addr parses.
    pub fn from_config(config: &GatewayConfig) -> Result<Self, CoreError> {
        parse_host_port(&config.postgres_addr)?;
        Ok(Self {
            addr: config.postgres_addr.clone(),
            password: config.postgres_password.clone(),
        })
    }

    async fn connect(&self) -> Result<tokio_postgres::Client, CoreError> {
        crate::connect(&self.addr, self.password.as_deref()).await
    }
}

#[async_trait]
impl UserStore for PostgresUserStore {
    async fn count(&self) -> Result<usize, CoreError> {
        let client = self.connect().await?;
        let count: i64 = client
            .query_one("SELECT COUNT(*) FROM users", &[])
            .await
            .map_err(|e| CoreError::LogStore(format!("users count: {e}")))?
            .get(0);
        Ok(count as usize)
    }

    async fn create(&self, username: &str, password_hash: &str) -> Result<(), CoreError> {
        let client = self.connect().await?;
        // id is minted here, not in SQL — same as the journal rows.
        client
            .execute(
                "INSERT INTO users (id, username, password_hash) VALUES ($1, $2, $3)",
                &[&Uuid::new_v4(), &username, &password_hash],
            )
            .await
            .map_err(|e| CoreError::LogStore(format!("users create {username}: {e}")))?;
        Ok(())
    }

    async fn create_if_empty(
        &self,
        username: &str,
        password_hash: &str,
    ) -> Result<bool, CoreError> {
        let mut client = self.connect().await?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| CoreError::LogStore(format!("users create_if_empty begin: {e}")))?;
        // READ COMMITTED lets two racing bootstraps each snapshot an empty
        // table and both insert — the xact advisory lock serializes them here.
        tx.query_one(
            "SELECT pg_advisory_xact_lock(hashtext('agentgate_users_bootstrap'))",
            &[],
        )
        .await
        .map_err(|e| CoreError::LogStore(format!("users bootstrap lock: {e}")))?;
        // the insert is skipped unless the table is empty — rowcount says who won.
        let rows = tx
            .execute(
                "INSERT INTO users (id, username, password_hash) \
                 SELECT $1, $2, $3 WHERE NOT EXISTS (SELECT 1 FROM users)",
                &[&Uuid::new_v4(), &username, &password_hash],
            )
            .await
            .map_err(|e| CoreError::LogStore(format!("users create_if_empty {username}: {e}")))?;
        tx.commit()
            .await
            .map_err(|e| CoreError::LogStore(format!("users create_if_empty commit: {e}")))?;
        Ok(rows > 0)
    }

    async fn get_by_username(&self, username: &str) -> Result<Option<String>, CoreError> {
        let client = self.connect().await?;
        let row = client
            .query_opt(
                "SELECT password_hash FROM users WHERE username = $1",
                &[&username],
            )
            .await
            .map_err(|e| CoreError::LogStore(format!("users read {username}: {e}")))?;
        Ok(row.map(|r| r.get(0)))
    }

    async fn update_password(
        &self,
        username: &str,
        password_hash: &str,
    ) -> Result<bool, CoreError> {
        let client = self.connect().await?;
        let rows = client
            .execute(
                "UPDATE users SET password_hash = $2 WHERE username = $1",
                &[&username, &password_hash],
            )
            .await
            .map_err(|e| CoreError::LogStore(format!("users update {username}: {e}")))?;
        Ok(rows > 0)
    }
}
