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
pub(crate) async fn connect(
    postgres_addr: &str,
    postgres_password: Option<&str>,
) -> Result<tokio_postgres::Client, CoreError> {
    let url = domain::config::postgres_url(postgres_addr, postgres_password);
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

#[cfg(test)]
mod tests {
    use super::*;
    use domain::config::GatewayConfig;
    use domain::model::{ApprovalRequest, Grant, Level};

    fn config(redis_addr: &str, postgres_addr: &str) -> GatewayConfig {
        GatewayConfig::from_toml(&format!(
            r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "{postgres_addr}"
redis_addr = "{redis_addr}"
signer_socket = "/run/agentgate/signer.sock"
"#
        ))
        .expect("config must parse")
    }

    type Builder = fn(&GatewayConfig) -> Result<(), CoreError>;

    fn builders() -> [(&'static str, Builder); 3] {
        [
            ("approval", |c| build_approval_store(c).map(|_| ())),
            ("grant", |c| build_grant_store(c).map(|_| ())),
            ("log", |c| build_log_store(c).map(|_| ())),
        ]
    }

    #[test]
    fn builds_from_bare_host_port_without_io() {
        // construction is lazy — no backend needs to be listening here
        let cfg = config("127.0.0.1:6379", "127.0.0.1:5432");
        for (name, build) in builders() {
            assert!(build(&cfg).is_ok(), "{name} must construct lazily");
        }
    }

    #[test]
    fn unparseable_addr_is_a_config_error() {
        let cases = [
            ("approval", config("[:::bad]", "127.0.0.1:5432")),
            ("grant", config("[:::bad]", "127.0.0.1:5432")),
            ("log", config("127.0.0.1:6379", "[:::bad]")),
        ];
        for ((name, cfg), (_, build)) in cases.into_iter().zip(builders()) {
            let err = match build(&cfg) {
                Ok(_) => panic!("{name}: bad addr must not construct"),
                Err(e) => e,
            };
            assert!(matches!(err, CoreError::Config(_)), "{name}: {err}");
        }
    }

    #[tokio::test]
    async fn unreachable_redis_fails_fast() {
        let cfg = config("127.0.0.1:1", "127.0.0.1:5432");
        let grant = Grant {
            agent: "agent1".into(),
            family: "docker restart".into(),
            target_host: "host1".into(),
        };
        let err = build_grant_store(&cfg)
            .expect("store")
            .put(&grant, Duration::from_secs(60))
            .await
            .expect_err("unreachable redis must fail");
        assert!(matches!(err, CoreError::GrantStore(_)), "{err}");

        let request = ApprovalRequest {
            id: None,
            agent: "agent1".into(),
            target_host: "host1".into(),
            family: "docker restart".into(),
            level: Level::LDanger,
            command_raw: "docker restart nginx".into(),
            host_key: "".into(),
            created_at: None,
        };
        let err = build_approval_store(&cfg)
            .expect("store")
            .create(&request, Duration::from_secs(60))
            .await
            .expect_err("unreachable redis must fail");
        assert!(matches!(err, CoreError::RequestStore(_)), "{err}");
    }
}
