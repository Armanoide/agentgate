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
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn request() -> SignatureRequest {
        SignatureRequest {
            agent: "agent1".into(),
            family: "docker restart".into(),
            target_host: "host1".into(),
            host_key: "ssh-ed25519 AAAA_TEST host1".into(),
            command_raw: "docker restart nginx".into(),
        }
    }

    /// Removes the socket file even when a test panics.
    struct SocketGuard(PathBuf);

    impl Drop for SocketGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn socket_path(name: &str) -> PathBuf {
        // macOS clock ticks are coarse — nanos alone collide between parallel tests
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(format!("ags-test-{name}-{nanos}-{seq}.sock"))
    }

    /// In-process fake signer: one canned response per connection, one line
    /// in / one line out — same contract as the real one.
    fn fake_signer(responses: Vec<serde_json::Value>) -> (PathBuf, tokio::task::JoinHandle<()>) {
        let path = socket_path("fake");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let task = tokio::spawn(async move {
            use tokio::net::UnixListener;
            let listener = UnixListener::from_std(listener).expect("convert");
            let mut queue = responses.into_iter();
            while let Ok((mut stream, _)) = listener.accept().await {
                let Some(response) = queue.next() else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    // read the request line (content ignored)
                    let _ = stream.read(&mut buf).await;
                    let mut line = serde_json::to_vec(&response).expect("response");
                    line.push(b'\n');
                    let _ = stream.write_all(&line).await;
                });
            }
        });
        (path, task)
    }

    /// Fake that accepts and never answers — the client must refuse in time.
    fn silent_signer() -> (PathBuf, tokio::task::JoinHandle<()>) {
        let path = socket_path("silent");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let task = tokio::spawn(async move {
            use tokio::net::UnixListener;
            let listener = UnixListener::from_std(listener).expect("convert");
            loop {
                if let Ok((stream, _)) = listener.accept().await {
                    // park the connection — never respond
                    tokio::spawn(async move {
                        let _hold = stream;
                        std::future::pending::<()>().await;
                    });
                }
            }
        });
        (path, task)
    }

    /// Fake that reads the request then drops the connection — the client
    /// sees a clean EOF, not a reset.
    fn closed_signer() -> (PathBuf, tokio::task::JoinHandle<()>) {
        let path = socket_path("closed");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let task = tokio::spawn(async move {
            use tokio::net::UnixListener;
            let listener = UnixListener::from_std(listener).expect("convert");
            loop {
                if let Ok((mut stream, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        let _ = stream.read(&mut buf).await;
                    });
                }
            }
        });
        (path, task)
    }

    fn client(path: &std::path::Path, timeout_ms: u64) -> UnixSignerClient {
        UnixSignerClient {
            socket_path: path.to_path_buf(),
            timeout: Duration::from_millis(timeout_ms),
        }
    }

    #[tokio::test]
    async fn round_trip_success_decodes_the_signature() {
        let sig = vec![0xAB; 64];
        let (path, _task) = fake_signer(vec![serde_json::json!({
            "signature": STANDARD.encode(&sig),
        })]);
        let _guard = SocketGuard(path.clone());
        let raw = client(&path, 500)
            .sign(&request())
            .await
            .expect("must sign");
        assert_eq!(raw, sig);
    }

    #[tokio::test]
    async fn refusal_carries_the_signer_reason() {
        let (path, _task) = fake_signer(vec![serde_json::json!({
            "error": "grant missing or expired",
        })]);
        let _guard = SocketGuard(path.clone());
        let err = client(&path, 500)
            .sign(&request())
            .await
            .expect_err("refusal must surface");
        assert!(
            matches!(err, CoreError::Signer(ref m) if m == "grant missing or expired"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn malformed_response_is_refused() {
        let (path, _task) = fake_signer(vec![serde_json::json!({"bogus": true})]);
        let _guard = SocketGuard(path.clone());
        let err = client(&path, 500)
            .sign(&request())
            .await
            .expect_err("malformed must refuse");
        assert!(
            matches!(err, CoreError::Signer(ref m) if m.contains("malformed response")),
            "{err}"
        );
    }

    #[tokio::test]
    async fn signature_of_the_wrong_size_is_refused() {
        let (path, _task) = fake_signer(vec![serde_json::json!({
            "signature": STANDARD.encode([0xAB; 10]),
        })]);
        let _guard = SocketGuard(path.clone());
        let err = client(&path, 500)
            .sign(&request())
            .await
            .expect_err("wrong size must refuse");
        assert!(
            matches!(err, CoreError::Signer(ref m) if m.contains("malformed signature")),
            "{err}"
        );
    }

    #[tokio::test]
    async fn malformed_base64_is_refused() {
        let (path, _task) = fake_signer(vec![serde_json::json!({
            "signature": "!!!not-base64!!!",
        })]);
        let _guard = SocketGuard(path.clone());
        let err = client(&path, 500)
            .sign(&request())
            .await
            .expect_err("bad base64 must refuse");
        assert!(
            matches!(err, CoreError::Signer(ref m) if m.contains("malformed signature")),
            "{err}"
        );
    }

    #[tokio::test]
    async fn oversized_response_is_refused() {
        let (path, _task) = fake_signer(vec![serde_json::json!({
            "signature": "x".repeat(80 * 1024),
        })]);
        let _guard = SocketGuard(path.clone());
        let err = client(&path, 500)
            .sign(&request())
            .await
            .expect_err("oversized must refuse");
        // exact reason: the cap, not the length check, must fire
        assert!(
            matches!(err, CoreError::Signer(ref m) if m == "response too large"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn dead_socket_fails_fast() {
        let path = socket_path("dead");
        // nothing listens here — connect must surface the refusal promptly
        let err = client(&path, 500)
            .sign(&request())
            .await
            .expect_err("dead socket must refuse");
        assert!(
            matches!(err, CoreError::Signer(ref m) if m.contains("connect signer socket")),
            "{err}"
        );
    }

    #[tokio::test]
    async fn silent_signer_refuses_within_the_bound() {
        let (path, _task) = silent_signer();
        let _guard = SocketGuard(path.clone());
        let started = std::time::Instant::now();
        // outer bound: a dead timeout wrapper in sign() must surface as a
        // failure here, not a hang
        let result =
            tokio::time::timeout(Duration::from_secs(2), client(&path, 100).sign(&request())).await;
        let err = match result {
            Err(_) => panic!("sign must not hang — outer bound fired (timeout wrapper removed?)"),
            Ok(Err(err)) => err,
            Ok(Ok(_)) => panic!("silent signer must refuse"),
        };
        assert!(
            matches!(err, CoreError::Signer(ref m) if m.contains("did not answer")),
            "{err}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "refusal must not hang: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn signer_closed_without_a_response_is_refused() {
        let (path, _task) = closed_signer();
        let _guard = SocketGuard(path.clone());
        let err = client(&path, 500)
            .sign(&request())
            .await
            .expect_err("closed socket must refuse");
        assert!(
            matches!(err, CoreError::Signer(ref m) if m.contains("closed without a response")),
            "{err}"
        );
    }

    #[test]
    fn empty_socket_path_is_a_config_error() {
        let toml = r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = ""
"#;
        let cfg = GatewayConfig::from_toml(toml).expect("config must parse");
        let err = UnixSignerClient::from_config(&cfg).expect_err("empty socket must refuse");
        assert!(matches!(err, CoreError::Config(_)), "{err}");
    }
}
