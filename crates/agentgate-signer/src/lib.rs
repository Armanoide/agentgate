//! `agentgate-signer` — the enforcement point: a local Unix socket whose one
//! job is signing commands backed by a valid grant in Redis. No TLS, no HTTP,
//! no SSH; the only network it touches is loopback Redis. The signing key
//! never leaves this process, so a compromised gateway can neither forge a
//! signature nor force one without a grant.

use agentgate_core::error::CoreError;
use agentgate_core::grant::{decode_grant, grant_key, matches};
use agentgate_core::model::SignatureRequest;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::Deserialize;
use signature::Signer;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// Oversized request is a refusal, never a hang.
const MAX_REQUEST_BYTES: usize = 64 * 1024;

/// Signer configuration — the minimal surface: socket, Redis, key.
#[derive(Debug, Clone, Deserialize)]
pub struct SignerConfig {
    pub socket_path: PathBuf,
    /// Bare host:port (like the gateway's redis_addr) — scheme added here.
    pub redis_addr: String,
    /// Ed25519 signing key, OpenSSH format, owner-only readable.
    pub key_path: PathBuf,
    /// Group the socket is granted to (mode 0660). Absent → 0600 (owner only).
    #[serde(default)]
    pub socket_group: Option<String>,
}

impl SignerConfig {
    /// Parse from TOML text — same pure pattern as the gateway config.
    pub fn from_toml(text: &str) -> Result<Self, CoreError> {
        let config: Self =
            toml::from_str(text).map_err(|e| CoreError::Config(format!("signer config: {e}")))?;
        if config.socket_path.as_os_str().is_empty() {
            return Err(CoreError::Config("socket_path is required".into()));
        }
        if config.key_path.as_os_str().is_empty() {
            return Err(CoreError::Config("key_path is required".into()));
        }
        let bad = || CoreError::Config(format!("redis addr: {}", config.redis_addr));
        let (_host, port) = config.redis_addr.rsplit_once(':').ok_or_else(bad)?;
        port.parse::<u16>().map_err(|_| bad())?;
        Ok(config)
    }
}

/// Load the signing key, fail-closed: unreadable file, any group/other
/// permission bit (read or write), or anything that is not an ed25519 key
/// refuses the boot.
pub fn load_signing_key(path: &Path) -> Result<ssh_key::PrivateKey, CoreError> {
    let pem = std::fs::read_to_string(path)
        .map_err(|e| CoreError::Config(format!("key {}: {e}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .map_err(|e| CoreError::Config(format!("key {}: {e}", path.display())))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(CoreError::Config(format!(
                "key {} must be owner-only readable, mode is {:o}",
                path.display(),
                mode & 0o777
            )));
        }
    }
    let key = ssh_key::PrivateKey::from_openssh(&pem)
        .map_err(|e| CoreError::Config(format!("key {}: {e}", path.display())))?;
    if key.algorithm() != ssh_key::Algorithm::Ed25519 {
        return Err(CoreError::Config("signer is ed25519-only".into()));
    }
    Ok(key)
}

/// Fields that would break the line-delimited wire contract are refused
/// outright — the payload must never be ambiguous about which value is which.
pub fn validate_request(request: &SignatureRequest) -> Result<(), CoreError> {
    for field in [
        &request.agent,
        &request.family,
        &request.target_host,
        &request.host_key,
        &request.command_raw,
    ] {
        if field.contains('\n') || field.contains('\r') {
            return Err(CoreError::Signer(
                "request fields must not contain newlines".into(),
            ));
        }
    }
    Ok(())
}

/// Canonical signed bytes, versioned so a future format change can never be
/// replayed against an old verifier. No trailing newline — both sides pin it.
pub fn payload(request: &SignatureRequest, ttl_secs: u64) -> Vec<u8> {
    format!(
        "agentgate-sign:v1\nagent={agent}\nfamily={family}\ntarget_host={target_host}\nhost_key={host_key}\ncommand={command_raw}\nttl={ttl_secs}",
        agent = request.agent,
        family = request.family,
        target_host = request.target_host,
        host_key = request.host_key,
        command_raw = request.command_raw,
        ttl_secs = ttl_secs,
    )
    .into_bytes()
}

/// Pure grant decision — the same scope contract as the gateway's store.
pub fn decide_grant(
    pttl_ms: Option<i64>,
    grant_json: Option<&str>,
    request: &SignatureRequest,
) -> Result<(), CoreError> {
    // PTTL alone judges validity: -2 (absent), -1 (no TTL) and 0 all
    // fail-closed — a grant without a Redis TTL is not an approval.
    if pttl_ms.unwrap_or(0) <= 0 {
        return Err(CoreError::GrantStore("grant missing or expired".into()));
    }
    let raw = grant_json.ok_or_else(|| CoreError::GrantStore("grant unreadable".into()))?;
    let grant = decode_grant(raw).map_err(|_| CoreError::GrantStore("grant unreadable".into()))?;
    if !matches(
        &grant,
        &request.agent,
        &request.family,
        &request.target_host,
    ) {
        return Err(CoreError::GrantStore("grant scope mismatch".into()));
    }
    Ok(())
}

/// Raw 64-byte Ed25519 signature over the canonical payload.
pub fn sign_with_key(
    key: &ssh_key::PrivateKey,
    request: &SignatureRequest,
    ttl_secs: u64,
) -> Result<Vec<u8>, CoreError> {
    let message = payload(request, ttl_secs);
    let sig = key
        .try_sign(&message)
        .map_err(|e| CoreError::Signer(format!("sign: {e}")))?;
    Ok(sig.as_bytes().to_vec())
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
    let listener = tokio::net::UnixListener::bind(&config.socket_path)
        .map_err(|e| CoreError::Signer(format!("bind {}: {e}", config.socket_path.display())))?;
    set_socket_permissions(&config.socket_path, config.socket_group.as_deref())?;
    println!("agentgate-signer serving {}", config.socket_path.display());
    loop {
        let (stream, _) = listener
            .accept()
            .await
            .map_err(|e| CoreError::Signer(format!("accept: {e}")))?;
        let key = key.clone();
        let redis_addr = config.redis_addr.clone();
        tokio::spawn(async move {
            // one request per connection; refusals answer on the socket, so
            // there is nothing to log — and request content must never be.
            let _ = serve_connection(stream, &key, &redis_addr).await;
        });
    }
}

/// Socket must never be more reachable than its deployment allows: 0600 by
/// default (owner only), 0660 to the shared group when one is configured.
fn set_socket_permissions(path: &Path, group: Option<&str>) -> Result<(), CoreError> {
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

/// Wire shape of a signature request — field names mirror core's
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

async fn serve_connection(
    mut stream: UnixStream,
    key: &ssh_key::PrivateKey,
    redis_addr: &str,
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
            match check_and_sign(key, redis_addr, &request).await {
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
    redis_addr: &str,
    request: &SignatureRequest,
) -> Result<serde_json::Value, String> {
    validate_request(request).map_err(|e| e.to_string())?;
    let grant = grant_key(&request.agent, &request.family, &request.target_host);
    // fresh connection per request — a pooled one outliving a Redis restart
    // would poison every later check (same reasoning as the gateway adapter)
    let client = redis::Client::open(format!("redis://{redis_addr}"))
        .map_err(|_| "grant check failed".to_string())?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use agentgate_core::grant::encode_grant;
    use agentgate_core::model::Grant;
    use signature::Verifier;
    use ssh_key::Algorithm;

    fn request() -> SignatureRequest {
        SignatureRequest {
            agent: "opencode".into(),
            family: "docker restart".into(),
            target_host: "node1".into(),
            host_key: "ssh-ed25519 AAAA_TEST node1".into(),
            command_raw: "docker restart nginx".into(),
        }
    }

    fn grant_json() -> String {
        encode_grant(&Grant {
            agent: "opencode".into(),
            family: "docker restart".into(),
            target_host: "node1".into(),
        })
    }

    #[test]
    fn payload_is_exact_versioned_bytes_without_trailing_newline() {
        let r = request();
        assert_eq!(
            String::from_utf8(payload(&r, 3600)),
            Ok("agentgate-sign:v1\nagent=opencode\nfamily=docker restart\ntarget_host=node1\nhost_key=ssh-ed25519 AAAA_TEST node1\ncommand=docker restart nginx\nttl=3600".to_string())
        );
    }

    #[test]
    fn request_with_newlines_is_refused() {
        let mut r = request();
        r.command_raw = "ls\nttl=99999".into();
        assert!(matches!(validate_request(&r), Err(CoreError::Signer(_))));
        r.command_raw = "docker restart nginx".into();
        assert!(validate_request(&r).is_ok());
    }

    #[test]
    fn decide_fails_closed_on_every_missing_or_mismatched_input() {
        let r = request();
        for pttl in [None, Some(0), Some(-2)] {
            assert!(matches!(
                decide_grant(pttl, Some(&grant_json()), &r),
                Err(CoreError::GrantStore(m)) if m == "grant missing or expired"
            ));
        }
        for json in [None, Some("not json"), Some(r#"{"agent":"a"}"#)] {
            assert!(matches!(
                decide_grant(Some(1000), json, &r),
                Err(CoreError::GrantStore(m)) if m == "grant unreadable"
            ));
        }
        let other = encode_grant(&Grant {
            agent: "hermes".into(),
            family: "docker restart".into(),
            target_host: "node1".into(),
        });
        assert!(matches!(
            decide_grant(Some(1000), Some(&other), &r),
            Err(CoreError::GrantStore(m)) if m == "grant scope mismatch"
        ));
        assert!(decide_grant(Some(1000), Some(&grant_json()), &r).is_ok());
    }

    #[test]
    fn config_requires_all_three_fields_and_parses_host_port() {
        let good = "socket_path = \"/run/agentgate/signer.sock\"\nredis_addr = \"127.0.0.1:6379\"\nkey_path = \"/etc/agentgate/signer_ed25519\"\n";
        assert!(SignerConfig::from_toml(good).is_ok());
        for bad in [
            "",
            "redis_addr = \"127.0.0.1:6379\"\nkey_path = \"/k\"",
            "socket_path = \"\"\nredis_addr = \"127.0.0.1:6379\"\nkey_path = \"/k\"",
            "socket_path = \"/s\"\nredis_addr = \"127.0.0.1\"\nkey_path = \"/k\"",
            "socket_path = \"/s\"\nredis_addr = \"host:notaport\"\nkey_path = \"/k\"",
            "socket_path = \"/s\"\nredis_addr = \"127.0.0.1:6379\"\nkey_path = \"\"",
        ] {
            assert!(
                matches!(SignerConfig::from_toml(bad), Err(CoreError::Config(_))),
                "must refuse: {bad:?}"
            );
        }
    }

    #[test]
    fn signature_is_raw_64_bytes_over_the_payload() {
        let key =
            ssh_key::PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519).expect("keygen");
        let r = request();
        let sig = sign_with_key(&key, &r, 3600).expect("sign");
        assert_eq!(sig.len(), 64);
        let sig = ssh_key::Signature::new(Algorithm::Ed25519, sig).expect("sig");
        // PublicKey::verify (inherent) is the sshsig flavor — call the raw trait
        Verifier::verify(key.public_key(), &payload(&r, 3600), &sig).expect("verifies");
        // a one-second-shifted ttl must NOT verify — the binding is exact
        let shifted = payload(&r, 3599);
        assert!(Verifier::verify(key.public_key(), &shifted, &sig).is_err());
    }
}
