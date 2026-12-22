//! Unix-socket client to `agentgate-signer` — the gateway's only path to a
//! signature. It holds no approval key: it can ask, never sign. The wire
//! contract is pinned by the signer: one JSON line in, one JSON
//! line out — `{"signature":"<base64>"}` or `{"error":"<raison>"}`.

use application::ports::SignerClient;
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use domain::config::GatewayConfig;
use domain::error::CoreError;
use domain::model::SignatureRequest;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// Legitimate responses are ~100 bytes; anything bigger is a broken peer.
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Total bound for the whole round trip. The signer's own worst case is
/// ~6 s (2 s connect + 2 s PTTL + 2 s GET, all bounded) — 10 s leaves
/// headroom without letting a wedged signer hang a request indefinitely.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// Wire shape — field names mirror the signer's `WireRequest`.
#[derive(Serialize)]
struct WireRequest<'a> {
    agent: &'a str,
    family: &'a str,
    target_host: &'a str,
    host_key: &'a str,
    command_raw: &'a str,
}

#[derive(Deserialize)]
struct WireResponse {
    signature: Option<String>,
    error: Option<String>,
}

/// Client over the local Unix socket. Construction is lazy — no I/O — so a
/// misconfigured path surfaces at the first call, never at boot.
#[derive(Debug)]
pub struct UnixSignerClient {
    socket_path: PathBuf,
    timeout: Duration,
}

impl UnixSignerClient {
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    pub fn from_config(config: &GatewayConfig) -> Result<Self, CoreError> {
        if config.signer_socket.as_os_str().is_empty() {
            return Err(CoreError::Config("signer_socket is required".into()));
        }
        Ok(Self::new(config.signer_socket.clone()))
    }

    async fn round_trip(&self, request: &SignatureRequest) -> Result<Vec<u8>, CoreError> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .map_err(|e| CoreError::Signer(format!("connect signer socket: {e}")))?;
        let wire = WireRequest {
            agent: &request.agent,
            family: &request.family,
            target_host: &request.target_host,
            host_key: &request.host_key,
            command_raw: &request.command_raw,
        };
        let mut line = serde_json::to_vec(&wire)
            .map_err(|e| CoreError::Signer(format!("encode request: {e}")))?;
        line.push(b'\n');
        stream
            .write_all(&line)
            .await
            .map_err(|e| CoreError::Signer(format!("write request: {e}")))?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let line = loop {
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|e| CoreError::Signer(format!("read response: {e}")))?;
            if n == 0 {
                return Err(CoreError::Signer("signer closed without a response".into()));
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                buf.truncate(pos);
                break buf;
            }
            if buf.len() > MAX_RESPONSE_BYTES {
                return Err(CoreError::Signer("response too large".into()));
            }
        };
        let resp: WireResponse = serde_json::from_slice(&line)
            .map_err(|e| CoreError::Signer(format!("malformed response: {e}")))?;
        // A refusal is authoritative — never trust a success that also says no.
        if let Some(reason) = resp.error {
            return Err(CoreError::Signer(reason));
        }
        let signature = resp
            .signature
            .ok_or_else(|| CoreError::Signer("malformed response".into()))?;
        let raw = STANDARD
            .decode(signature)
            .map_err(|e| CoreError::Signer(format!("malformed signature: {e}")))?;
        if raw.len() != 64 {
            return Err(CoreError::Signer("malformed signature".into()));
        }
        Ok(raw)
    }
}

#[async_trait]
impl SignerClient for UnixSignerClient {
    async fn sign(&self, request: &SignatureRequest) -> Result<Vec<u8>, CoreError> {
        tokio::time::timeout(self.timeout, self.round_trip(request))
            .await
            .map_err(|_| CoreError::Signer("signer did not answer in time".into()))?
    }

    async fn ping(&self) -> Result<(), CoreError> {
        tokio::time::timeout(self.timeout, UnixStream::connect(&self.socket_path))
            .await
            .map_err(|_| CoreError::Signer("signer ping timed out".into()))?
            .map_err(|e| CoreError::Signer(format!("connect signer socket: {e}")))?;
        Ok(())
    }
}

/// Factory mirroring `build_grant_store`, wired by the gateway composition root.
pub fn build_signer_client(config: &GatewayConfig) -> Result<Box<dyn SignerClient>, CoreError> {
    Ok(Box::new(UnixSignerClient::from_config(config)?))
}

#[cfg(test)]
mod tests;
