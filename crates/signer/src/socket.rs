//! The signing socket — one request per connection, fail-closed.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use domain::error::CoreError;
use domain::grant::grant_key;
use domain::model::SignatureRequest;
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use crate::config::SignerConfig;
use crate::keys::load_signing_key;
use crate::sign::{decide_grant, sign_with_key, validate_request};

/// Oversized request is a refusal, never a hang.
const MAX_REQUEST_BYTES: usize = 64 * 1024;

/// Wire shape of a signature request — field names mirror domain's
/// `SignatureRequest`; unknown fields are ignored, missing ones refused.
#[derive(Deserialize)]
struct WireRequest {
    agent: String,
    family: String,
    target_host: String,
    host_key: String,
    command_raw: String,
}

impl From<WireRequest> for SignatureRequest {
    fn from(wire: WireRequest) -> Self {
        SignatureRequest {
            agent: wire.agent,
            family: wire.family,
            target_host: wire.target_host,
            host_key: wire.host_key,
            command_raw: wire.command_raw,
        }
    }
}

/// Liveness probe: connect to the signing socket and close without a request.
pub async fn healthcheck(socket_path: &std::path::Path) -> Result<(), CoreError> {
    tokio::time::timeout(Duration::from_secs(2), UnixStream::connect(socket_path))
        .await
        .map_err(|_| CoreError::Signer("healthcheck timed out".into()))?
        .map_err(|e| CoreError::Signer(format!("connect {}: {e}", socket_path.display())))?;
    Ok(())
}

/// Serve the signing socket forever. Boot order is fail-closed: a bad key
/// file never reaches bind. Nothing but the socket path is ever logged.
pub async fn run(config: SignerConfig) -> Result<(), CoreError> {
    let key = Arc::new(load_signing_key(&config.key_path)?);
    match std::fs::remove_file(&config.socket_path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(CoreError::Signer(format!(
                "stale socket {}: {e}",
                config.socket_path.display()
            )))
        }
    }
    // socket born owner-only: restore the umask right after the bind so the
    // process-global side effect never outlives the bind itself
    let prev_umask = unsafe { libc::umask(0o177) };
    let bind_result = tokio::net::UnixListener::bind(&config.socket_path);
    unsafe { libc::umask(prev_umask) };
    let listener = bind_result
        .map_err(|e| CoreError::Signer(format!("bind {}: {e}", config.socket_path.display())))?;
    set_socket_permissions(&config.socket_path, config.socket_group.as_deref())?;
    println!("agentgate-signer serving {}", config.socket_path.display());
    let redis_url = domain::config::redis_url(&config.redis_addr, config.redis_password.as_deref());
    loop {
        let (stream, _) = listener
            .accept()
            .await
            .map_err(|e| CoreError::Signer(format!("accept: {e}")))?;
        let key = key.clone();
        let redis_url = redis_url.clone();
        tokio::spawn(async move {
            // one request per connection; refusals answer on the socket, so
            // there is nothing to log — and request content must never be.
            let _ = serve_connection(stream, &key, &redis_url).await;
        });
    }
}

async fn serve_connection(
    mut stream: UnixStream,
    key: &ssh_key::PrivateKey,
    redis_url: &str,
) -> std::io::Result<()> {
    // shortcut: no read timeout — a silent client pins a task + fd. The socket
    // is local and permission-guarded, so the risk is a local client idling,
    // not a network peer. Tighten when a real gateway connection profile exists.
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let line = loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(()); // closed without a request — nothing to answer
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            buf.truncate(pos);
            break buf;
        }
        if buf.len() > MAX_REQUEST_BYTES {
            return respond(
                &mut stream,
                &serde_json::json!({"error": "request too large"}),
            )
            .await;
        }
    };
    let outcome = match serde_json::from_slice::<WireRequest>(&line) {
        Err(_) => serde_json::json!({"error": "malformed request"}),
        Ok(wire) => {
            let request = SignatureRequest::from(wire);
            match check_and_sign(key, redis_url, &request).await {
                Ok(body) => body,
                Err(reason) => serde_json::json!({"error": reason}),
            }
        }
    };
    respond(&mut stream, &outcome).await
}

/// Grant re-check straight from Redis (the gateway wrote it, we only read),
/// then sign. Infra failures answer generically — no detail leak.
async fn check_and_sign(
    key: &ssh_key::PrivateKey,
    redis_url: &str,
    request: &SignatureRequest,
) -> Result<serde_json::Value, String> {
    validate_request(request).map_err(|e| e.to_string())?;
    let grant = grant_key(&request.agent, &request.family, &request.target_host);
    // fresh connection per request — a pooled one outliving a Redis restart
    // would poison every later check (same reasoning as the gateway adapter)
    let client = redis::Client::open(redis_url).map_err(|_| "grant check failed".to_string())?;
    let config = tokio_redis_config();
    let mut conn = client
        .get_multiplexed_async_connection_with_config(&config)
        .await
        .map_err(|_| "grant check failed".to_string())?;
    let pttl_ms: i64 = redis::cmd("PTTL")
        .arg(&grant)
        .query_async(&mut conn)
        .await
        .map_err(|_| "grant check failed".to_string())?;
    let stored: Option<String> = if pttl_ms > 0 {
        redis::cmd("GET")
            .arg(&grant)
            .query_async(&mut conn)
            .await
            .map_err(|_| "grant check failed".to_string())?
    } else {
        None
    };
    decide_grant(Some(pttl_ms), stored.as_deref(), request).map_err(|e| e.to_string())?;
    // ceil: PTTL never exceeds the EX seconds that set it, so this never
    // overstates the ttl — it is at most the EX seconds asked for.
    let ttl_secs = ((pttl_ms + 999) / 1000).max(1) as u64;
    let sig = sign_with_key(key, request, ttl_secs).map_err(|_| "signing failed".to_string())?;
    Ok(serde_json::json!({"signature": STANDARD.encode(sig)}))
}

/// 2s bounds — a wedged Redis must not hang the enforcement point.
fn tokio_redis_config() -> redis::AsyncConnectionConfig {
    redis::AsyncConnectionConfig::new()
        .set_connection_timeout(Some(Duration::from_secs(2)))
        .set_response_timeout(Some(Duration::from_secs(2)))
}

async fn respond(stream: &mut UnixStream, body: &serde_json::Value) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(body)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    line.push(b'\n');
    stream.write_all(&line).await?;
    stream.flush().await
}

/// Socket must never be more reachable than its deployment allows: 0600 by
/// default (owner only), 0660 to the shared group when one is configured.
fn set_socket_permissions(path: &std::path::Path, group: Option<&str>) -> Result<(), CoreError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = if group.is_some() { 0o660 } else { 0o600 };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| CoreError::Signer(format!("socket {}: {e}", path.display())))?;
    if let Some(group) = group {
        // chgrp needs the group id — resolve it once per boot, fail-closed.
        let gid = parse_group_id(group)?;
        let c_path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|e| CoreError::Signer(format!("socket {}: {e}", path.display())))?;
        // chown with -1 keeps the owner; only the group changes
        if unsafe { libc::chown(c_path.as_ptr(), u32::MAX, gid) } != 0 {
            let e = std::io::Error::last_os_error();
            return Err(CoreError::Signer(format!(
                "socket {} group {group}: {e}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Resolve a group name to its gid — the signer cannot assume the group exists.
fn parse_group_id(group: &str) -> Result<u32, CoreError> {
    // getgrnam via libc; fail-closed on an unknown group
    use std::ffi::CString;
    let c_group =
        CString::new(group).map_err(|_| CoreError::Signer(format!("socket group: {group}")))?;
    let entry = unsafe { libc::getgrnam(c_group.as_ptr()) };
    if entry.is_null() {
        return Err(CoreError::Signer(format!("unknown group {group}")));
    }
    Ok(unsafe { (*entry).gr_gid } as u32)
}
