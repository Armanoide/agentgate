//! Boot the gateway and assemble its HTTP surface: load the versioned TOML
//! config and serve the agent-facing API under `/api` over TLS when
//! `tls_cert`/`tls_key` are set, plain HTTP when both are absent (trusted
//! LAN only). Called by `agentgate serve`; `run()` never reads the process
//! environment — the CLI layer resolves the config path.

use crate::api::{command, decision, policy, status, AppState};
use crate::auth::parse_registered_keys;
use crate::wiring::wire;
use anyhow::Context;
use axum::{
    extract::{Request, State},
    http::{header, HeaderValue, StatusCode, Uri},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use domain::config::GatewayConfig;
use std::fs;
use std::path::{Path, PathBuf};
use tower_http::services::{ServeDir, ServeFile};
use tower_http::trace::{
    DefaultMakeSpan, DefaultOnFailure, DefaultOnRequest, DefaultOnResponse, TraceLayer,
};
use tracing::Level;

/// Where the built console lives in the image (`web/dist` baked at build).
const CONSOLE_DIR: &str = "/srv/agentgate/console";

pub async fn run(config_path: &str) -> anyhow::Result<std::process::ExitCode> {
    tracing_subscriber::fmt().init();

    let config = load_config(config_path)?;
    let tls = pick_tls(&config)?;

    let keys = parse_registered_keys(&config)?;
    let state = wire(&config, keys)?;

    // Schema before any traffic: an unjournalled or half-shaped database
    // aborts the boot rather than serving writes into it (fail-closed).
    // The fake-backend harness has no Postgres to migrate — in-memory only.
    #[cfg(not(feature = "fake-backend"))]
    stores::migrations::migrate(&config)
        .await
        .context("migrations")?;

    // Background hash-chain verification — read-only, enabled by default (3600s; 0 disables it).
    let _jobs = crate::jobs::spawn(&config, state.logs.clone());

    let listen: std::net::SocketAddr = config
        .listen
        .parse()
        .context("listen address must be host:port")?;

    match tls {
        Some((cert, key)) => {
            let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(&cert, &key)
                .await
                .with_context(|| format!("tls cert/key {}", cert.display()))?;
            tracing::info!(
                listen = %config.listen,
                agents = config.agents.len(),
                "gateway serving TLS"
            );
            axum_server::bind_rustls(listen, tls)
                .serve(router(state).into_make_service())
                .await
                .context("serve")?;
        }
        None => {
            tracing::warn!(
                listen = %config.listen,
                agents = config.agents.len(),
                "gateway serving plain HTTP — trusted LAN only"
            );
            axum_server::bind(listen)
                .serve(router(state).into_make_service())
                .await
                .context("serve")?;
        }
    }
    Ok(std::process::ExitCode::SUCCESS)
}

/// The router — one `/api` surface: agent endpoints and the console JSON
/// under `/api/console`, the SPA static surface everywhere else. In-process
/// tests exercise this directly via tower oneshot; TLS is only for the real
/// binary.
pub fn router(state: AppState) -> Router {
    let hsts = state.config.tls_cert.is_some();
    let routes_console = crate::api::console::routes(state.clone())
        // an unknown /api/console/* path is a 404, never the SPA index
        .fallback(not_found_response);
    let routes_api = Router::new()
        .merge(command::routes())
        .merge(status::routes())
        .merge(decision::routes())
        .merge(policy::routes())
        .nest("/console", routes_console)
        // an unknown /api/* path is a 404, never the SPA index served by the
        // outer fallback once the console is baked in
        .fallback(not_found_response)
        .with_state(state);
    let app = Router::new()
        .route("/healthz", get(healthz))
        .nest("/api", routes_api);
    let app = if Path::new(CONSOLE_DIR).join("index.html").exists() {
        // SPA: real files serve as themselves, any other GET gets index.html.
        app.fallback_service(
            ServeDir::new(CONSOLE_DIR)
                .fallback(ServeFile::new(format!("{CONSOLE_DIR}/index.html"))),
        )
    } else {
        // Console not baked into this image — `/` says so plainly, never 404.
        app.fallback(console_unavailable)
    };
    app.layer(
        TraceLayer::new_for_http()
            .make_span_with(DefaultMakeSpan::new().level(Level::INFO))
            .on_request(DefaultOnRequest::new().level(Level::INFO))
            .on_response(DefaultOnResponse::new().level(Level::INFO))
            .on_failure(DefaultOnFailure::new().level(Level::ERROR)),
    )
    .layer(axum::middleware::from_fn_with_state(hsts, security_headers))
}

/// Unauthenticated liveness probe — no dependency data, no session.
async fn healthz() -> Json<serde_json::Value> {
    Json(serde_json::json!({"status": "ok"}))
}

/// Response hardening for both SPA and API surfaces; HSTS only over TLS.
async fn security_headers(State(hsts): State<bool>, req: Request, next: Next) -> Response {
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    // hash is the inline theme script in web/index.html — update both together
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'sha256-3KvW1J6BQxH4xIdmU9vLfucy5rnLednZHdmKOI+uKPU='; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        ),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if hsts {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    response
}

/// The 404 for unknown paths — the same answer the SPA-less fallback gives, so
/// `/api/*` misses read identically everywhere.
async fn not_found_response() -> Response {
    (StatusCode::NOT_FOUND, "Not Found").into_response()
}

/// No console in the image: `/` answers with a plain notice, static paths 404.
async fn console_unavailable(uri: Uri) -> Response {
    if uri.path() == "/" {
        (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            "console unavailable",
        )
            .into_response()
    } else {
        not_found_response().await
    }
}

/// Fail-closed: exactly one of cert/key aborts the boot; plain HTTP only when neither is set (trusted LAN).
fn pick_tls(config: &GatewayConfig) -> anyhow::Result<Option<(PathBuf, PathBuf)>> {
    match (&config.tls_cert, &config.tls_key) {
        (Some(cert), Some(key)) => Ok(Some((cert.clone(), key.clone()))),
        (None, None) => Ok(None),
        _ => anyhow::bail!(
            "tls_cert and tls_key must be set together — half a TLS config is refused"
        ),
    }
}

fn load_config(path: &str) -> anyhow::Result<GatewayConfig> {
    let text = fs::read_to_string(path).with_context(|| format!("config file {path}"))?;
    Ok(GatewayConfig::from_toml(&text)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_config(name: &str, content: &str) -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("agentgate-gw-{name}-{}.toml", std::process::id()));
        fs::write(&path, content).unwrap();
        path
    }

    #[test]
    fn loads_config_from_file_with_empty_matrix() {
        let path = temp_config(
            "empty",
            r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
"#,
        );
        let cfg = load_config(path.to_str().unwrap()).expect("file config must load");
        assert!(cfg.agents.is_empty());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn loads_example_config() {
        let path = format!(
            "{}/../../config/gateway.example.toml",
            env!("CARGO_MANIFEST_DIR")
        );
        let cfg = load_config(&path).expect("example config must load");
        assert!(!cfg.agents.is_empty());
    }

    #[test]
    fn alternative_config_loads_with_different_addresses() {
        // The alternative config is pure TOML — moving the gateway needs no recompile.
        let path = temp_config(
            "host2-alt",
            r#"listen = "0.0.0.0:8443"
bao_addr = "https://10.99.99.3:8200"
postgres_addr = "10.99.99.3:5432"
redis_addr = "10.99.99.3:6379"
signer_socket = "/run/agentgate/signer.sock"

[[hosts]]
host = "host2"
host_key = "ssh-ed25519 AAAA_TEST host2"
"#,
        );
        let cfg = load_config(path.to_str().unwrap()).expect("alternative config must load");
        assert_eq!(cfg.listen, "0.0.0.0:8443");
        assert_eq!(cfg.bao_addr, "https://10.99.99.3:8200");
        assert_eq!(cfg.postgres_addr, "10.99.99.3:5432");
        assert_eq!(cfg.redis_addr, "10.99.99.3:6379");
        assert_eq!(cfg.hosts.len(), 1);
        assert_eq!(cfg.hosts[0].host, "host2");
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn gateway_holds_no_approval_key() {
        // The gateway holds nothing that can authorize or sign — only the
        // mTLS identity for the vault and its own TLS material, all as paths.
        let path = format!(
            "{}/../../config/gateway.example.toml",
            env!("CARGO_MANIFEST_DIR")
        );
        let text = fs::read_to_string(&path).expect("example config must exist");
        for forbidden in [
            "approval_key",
            "sign_key",
            "signing_key",
            "private_key",
            "-----BEGIN",
        ] {
            assert!(
                !text.contains(forbidden),
                "example must not hold approval key material: {forbidden}"
            );
        }
        let cfg = load_config(&path).expect("example config must load");
        let key = cfg.bao_client_key.expect("bao client key path must be set");
        assert!(
            key.starts_with("/etc/agentgate/"),
            "bao client key must be a path, not a value: {}",
            key.display()
        );
    }

    #[test]
    fn missing_config_file_is_an_error() {
        assert!(load_config("/nonexistent/agentgate.toml").is_err());
    }

    fn config_with_tls(cert: &str, key: &str) -> GatewayConfig {
        let extra = match (cert.is_empty(), key.is_empty()) {
            (true, true) => String::new(),
            (false, true) => format!("tls_cert = \"{cert}\"\n"),
            (true, false) => format!("tls_key = \"{key}\"\n"),
            _ => format!("tls_cert = \"{cert}\"\ntls_key = \"{key}\"\n"),
        };
        GatewayConfig::from_toml(&format!(
            r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
{extra}"#
        ))
        .expect("config must parse")
    }

    #[test]
    fn pick_tls_neither_present_is_plain_http() {
        assert!(pick_tls(&config_with_tls("", "")).unwrap().is_none());
    }

    #[test]
    fn pick_tls_both_present_is_tls() {
        let pair = pick_tls(&config_with_tls("/a.crt", "/a.key")).unwrap();
        assert_eq!(
            pair,
            Some((PathBuf::from("/a.crt"), PathBuf::from("/a.key")))
        );
    }

    #[test]
    fn pick_tls_half_config_is_refused() {
        assert!(pick_tls(&config_with_tls("/a.crt", "")).is_err());
        assert!(pick_tls(&config_with_tls("", "/a.key")).is_err());
    }
}
