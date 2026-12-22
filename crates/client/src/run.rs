//! Submit one command through the gateway — thin glue over the wire contract.
//! A pending approval blocks: the client prints `[waiting approval <id>]`
//! and polls `/api/status` until the operator resolves, then relives today's
//! manual retry — re-POST `/api/command` and let the grant execute it.

use serde::Deserialize;
use ssh_key::{Algorithm, PrivateKey};
use std::future::Future;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::error::ClientError;
use crate::signing::signature_header;
use domain::model::ExitCode;
use domain::wire::{
    CommandResponse, DecisionRequest, DecisionResponse, SignedBody, AUTH_NAMESPACE,
    DECISION_NAMESPACE, STATUS_NAMESPACE,
};

/// Everything the client needs for one submission.
pub struct RunArgs {
    /// Gateway URL as passed (e.g. `https://host2.local:8443`) — used as-is, no trailing slash added.
    pub gateway: String,
    /// Path to the OpenSSH Ed25519 private key.
    pub agent_key: String,
    /// Path to a CA/self-signed gateway cert (PEM) to trust; `None` uses system roots.
    pub gateway_ca: Option<String>,
    pub command: String,
    pub host: String,
    /// Target unix user (the CLI defaults it to `agent`).
    pub user: String,
}

/// Load the agent key — owner-only mode enforced, Ed25519 only (the signer's
/// loose-key refusal, mirrored: a reachable key is a reachable agent).
pub fn load_key(path: &std::path::Path) -> Result<PrivateKey, ClientError> {
    let pem = std::fs::read_to_string(path).map_err(|e| {
        ClientError::Usage(format!("cannot load agent key {}: {e}", path.display()))
    })?;
    let metadata = std::fs::metadata(path).map_err(|e| {
        ClientError::Usage(format!("cannot load agent key {}: {e}", path.display()))
    })?;
    use std::os::unix::fs::PermissionsExt;
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(ClientError::Usage(format!(
            "agent key {} must be owner-only (chmod 600)",
            path.display()
        )));
    }
    let key = PrivateKey::from_openssh(&pem).map_err(|e| {
        ClientError::Usage(format!("cannot load agent key {}: {e}", path.display()))
    })?;
    if key.algorithm() != Algorithm::Ed25519 {
        return Err(ClientError::Usage("agent key must be Ed25519".into()));
    }
    Ok(key)
}

/// The `/api/status` poll answer — `granted` / `pending` / `expired` / `declined`
/// (a refused/error envelope also parses: extra fields are ignored).
#[derive(Deserialize)]
struct StatusResponse {
    statut: String,
}

/// Poll interval — the request's own TTL bounds the wait, no client-side cap.
const APPROVAL_POLL: Duration = Duration::from_millis(750);

/// The line printed while the client blocks on the operator's decision.
fn waiting_line(id: Option<&str>) -> String {
    match id {
        Some(id) => format!("[waiting approval {id}]"),
        None => "[waiting approval]".into(),
    }
}

/// One reqwest::Client build path — system roots by default, or only the
/// pinned CA when the caller passes one (system roots disabled, not weakened).
pub fn build_client(gateway_ca: Option<&str>) -> Result<reqwest::Client, ClientError> {
    let builder = reqwest::Client::builder();
    let Some(path) = gateway_ca else {
        return builder
            .build()
            .map_err(|e| ClientError::Connexion(format!("cannot build gateway client: {e}")));
    };
    let bytes = std::fs::read(path)
        .map_err(|e| ClientError::Usage(format!("cannot read gateway CA {path}: {e}")))?;
    let cert = reqwest::Certificate::from_pem(&bytes).map_err(|e| {
        ClientError::Usage(format!(
            "gateway CA {path} is not a valid PEM certificate: {e}"
        ))
    })?;
    builder
        .add_root_certificate(cert)
        .tls_built_in_root_certs(false)
        .build()
        .map_err(|e| ClientError::Connexion(format!("cannot build gateway client: {e}")))
}

/// Scheme-derived CA: for an http:// gateway the CA is inert — drop it with a warning;
/// for https:// (and anything else) it is kept as-is.
pub fn drop_ca_for_http(gateway: &str, ca: Option<String>) -> Option<String> {
    let is_http = gateway.trim().to_lowercase().starts_with("http://");
    if is_http {
        if ca.is_some() {
            eprintln!(
                "warning: gateway URL is http:// — ignoring the gateway CA (https:// URLs only)"
            );
        }
        None
    } else {
        ca
    }
}

/// Fresh signed body for one POST — every attempt carries its own `ts`, so
/// a long wait never replays a stale timestamp. Each endpoint signs under its
/// own namespace — the gateway verifies the same one.
fn signed_body(
    key: &PrivateKey,
    args: &RunArgs,
    namespace: &str,
) -> Result<(Vec<u8>, String), ClientError> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| ClientError::Connexion(format!("cannot read system clock: {e}")))?
        .as_secs();
    let body = serde_json::to_vec(&SignedBody {
        command: args.command.clone(),
        host: args.host.clone(),
        user: args.user.clone(),
        ts,
    })
    .map_err(|e| ClientError::Connexion(format!("cannot encode request body: {e}")))?;
    let header = signature_header(key, &body, namespace)?;
    Ok((body, header))
}

/// POST /api/command and parse the envelope.
pub async fn post_command(
    client: &reqwest::Client,
    args: &RunArgs,
    key: &PrivateKey,
) -> Result<CommandResponse, ClientError> {
    let (body, header) = signed_body(key, args, AUTH_NAMESPACE)?;
    let resp = client
        .post(format!("{}/api/command", args.gateway))
        .header("content-type", "application/json")
        .header("X-Agent-Signature", header)
        .body(body)
        .send()
        .await
        .map_err(|e| ClientError::Connexion(format!("gateway request failed: {e}")))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| ClientError::Connexion(format!("cannot read gateway response: {e}")))?;
    serde_json::from_str(&text).map_err(|e| {
        ClientError::Connexion(format!("unparseable gateway response ({status}): {e}"))
    })
}

/// One `/api/status` poll — same signed body shape as `/api/command`, its own
/// namespace, fresh `ts`.
async fn poll_status(
    client: &reqwest::Client,
    args: &RunArgs,
    key: &PrivateKey,
) -> Result<String, ClientError> {
    let (body, header) = signed_body(key, args, STATUS_NAMESPACE)?;
    let resp = client
        .post(format!("{}/api/status", args.gateway))
        .header("content-type", "application/json")
        .header("X-Agent-Signature", header)
        .body(body)
        .send()
        .await
        .map_err(|e| ClientError::Connexion(format!("status request failed: {e}")))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| ClientError::Connexion(format!("cannot read status response: {e}")))?;
    let parsed: StatusResponse = serde_json::from_str(&text).map_err(|e| {
        ClientError::Connexion(format!("unparseable status response ({status}): {e}"))
    })?;
    Ok(parsed.statut)
}

/// POST `/api/decision` with a caller-built body — the operator's round-2 answer.
/// Signs the body exactly as given (its `ts` is the caller's), sends the
/// operator token header, POSTs once, parses the envelope. Never re-posts:
/// the caller's flow decides.
pub async fn post_decision(
    client: &reqwest::Client,
    gateway: &str,
    key: &PrivateKey,
    body: &DecisionRequest,
    operator_token: &str,
) -> Result<DecisionResponse, ClientError> {
    let raw = serde_json::to_vec(body)
        .map_err(|e| ClientError::Usage(format!("cannot encode decision body: {e}")))?;
    let header = signature_header(key, &raw, DECISION_NAMESPACE)?;
    let resp = client
        .post(format!("{gateway}/api/decision"))
        .header("content-type", "application/json")
        .header("X-Agent-Signature", header)
        .header("X-Operator-Token", operator_token)
        .body(raw)
        .send()
        .await
        .map_err(|e| ClientError::Connexion(format!("decision request failed: {e}")))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| ClientError::Connexion(format!("cannot read decision response: {e}")))?;
    serde_json::from_str(&text).map_err(|e| {
        ClientError::Connexion(format!("unparseable decision response ({status}): {e}"))
    })
}

/// Poll until the operator resolves. The gateway answers `expired` when the
/// request's own TTL lapses — the loop needs no extra cap. Anything outside
/// the four statuts is a gateway misbehaving: honest error, never a guess.
async fn wait_for_approval<P, PF, S, SF>(mut poll: P, mut sleep: S) -> Result<String, ClientError>
where
    P: FnMut() -> PF,
    PF: Future<Output = Result<String, ClientError>>,
    S: FnMut() -> SF,
    SF: Future<Output = ()>,
{
    loop {
        sleep().await;
        let statut = poll().await?;
        match statut.as_str() {
            "granted" | "declined" | "expired" => return Ok(statut),
            "pending" => continue,
            other => {
                return Err(ClientError::Connexion(format!(
                    "unexpected /api/status statut: {other}"
                )))
            }
        }
    }
}

/// Print the gateway's user-visible outcome, exactly as a fresh run does.
fn print_outcome(parsed: &CommandResponse) {
    if let Some(sortie) = &parsed.sortie {
        println!("{sortie}");
    }
    if let Some(raison) = &parsed.raison {
        eprintln!("{raison}");
    }
}

/// Submit one command through the gateway. Returns the gateway's semantic exit
/// code (0 executed, 6 refused, 7 pending/expired, 9 error). A `pending`
/// answer blocks the client until the operator resolves it.
pub async fn run(args: &RunArgs) -> Result<u8, ClientError> {
    if args.gateway.trim().is_empty() {
        return Err(ClientError::Usage("gateway URL is empty".into()));
    }
    if args.agent_key.trim().is_empty() {
        return Err(ClientError::Usage("agent key path is empty".into()));
    }

    let key = load_key(std::path::Path::new(&args.agent_key))?;

    let client = build_client(args.gateway_ca.as_deref())?;
    let parsed = post_command(&client, args, &key).await?;

    if parsed.statut != "pending" {
        print_outcome(&parsed);
        return Ok(parsed.code_retour as u8);
    }

    // Pending — block on the operator's decision, told by id.
    println!("{}", waiting_line(parsed.id.as_deref()));
    match wait_for_approval(
        || poll_status(&client, args, &key),
        || tokio::time::sleep(APPROVAL_POLL),
    )
    .await?
    .as_str()
    {
        // granted — relaunch /api/command exactly as a manual retry would; the
        // gateway executes through the grant and this response is final.
        "granted" => {
            let parsed = post_command(&client, args, &key).await?;
            print_outcome(&parsed);
            Ok(parsed.code_retour as u8)
        }
        "declined" => {
            eprintln!("[approval declined]");
            Ok(ExitCode::Refused.code() as u8)
        }
        "expired" => {
            eprintln!("[approval request expired]");
            Ok(ExitCode::ApprovalRequired.code() as u8)
        }
        // wait_for_approval only ever returns granted, declined or expired.
        other => unreachable!("wait_for_approval statut: {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::wire::DecisionKind;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, Mutex};

    fn temp_key(mode: u32) -> std::path::PathBuf {
        // macOS clock ticks are coarse — nanos alone collide between parallel tests
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "agentgate-test-key-{}-{nanos}-{seq}.pem",
            std::process::id()
        ));
        std::fs::write(&path, "not a real key").expect("write temp key");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    fn args(key: &std::path::Path) -> RunArgs {
        RunArgs {
            gateway: "http://127.0.0.1:1".into(),
            agent_key: key.to_string_lossy().to_string(),
            gateway_ca: None,
            command: "id".into(),
            host: "host1".into(),
            user: "agent".into(),
        }
    }

    #[tokio::test]
    async fn loose_agent_key_is_refused() {
        let key = temp_key(0o644);
        let err = run(&args(&key)).await.expect_err("loose key must refuse");
        assert!(matches!(err, ClientError::Usage(_)));
        assert!(
            err.to_string().contains("owner-only")
                || err.to_string().contains("must be owner-only")
        );
        let _ = std::fs::remove_file(key);
    }

    #[tokio::test]
    async fn owner_only_key_passes_the_mode_check() {
        let key = temp_key(0o600);
        let err = run(&args(&key)).await.expect_err("garbage key must fail");
        assert!(err.to_string().contains("cannot load agent key"));
        let _ = std::fs::remove_file(key);
    }

    #[test]
    fn waiting_line_carries_the_id_or_stands_alone_for_legacy() {
        assert_eq!(
            waiting_line(Some("a7f2-9c3d")),
            "[waiting approval a7f2-9c3d]"
        );
        assert_eq!(waiting_line(None), "[waiting approval]");
    }

    #[test]
    fn http_gateway_drops_the_ca_https_keeps_it() {
        assert_eq!(
            drop_ca_for_http("http://gw:8443", Some("/ca.pem".into())),
            None
        );
        assert_eq!(
            drop_ca_for_http("HTTP://gw:8443", Some("/ca.pem".into())),
            None
        );
        assert_eq!(
            drop_ca_for_http("  http://gw:8443  ", Some("/ca.pem".into())),
            None
        );
        assert_eq!(
            drop_ca_for_http("https://gw:8443", Some("/ca.pem".into())).as_deref(),
            Some("/ca.pem")
        );
        // None stays None — no warning, no panic
        assert_eq!(drop_ca_for_http("http://gw:8443", None), None);
    }

    /// Poll script: instant sleeps, canned statuts — the loop logic without
    /// a gateway or wall-clock waiting.
    struct PollScript {
        statuts: std::collections::VecDeque<Result<String, ClientError>>,
        polls: Arc<Mutex<usize>>,
    }

    fn scripted(statuts: &[&str]) -> PollScript {
        PollScript {
            statuts: statuts.iter().map(|s| Ok((*s).to_string())).collect(),
            polls: Arc::new(Mutex::new(0)),
        }
    }

    impl PollScript {
        fn poll(
            &mut self,
        ) -> std::pin::Pin<Box<dyn Future<Output = Result<String, ClientError>> + Send>> {
            let next = self.statuts.pop_front().expect("script exhausted");
            *self.polls.lock().unwrap() += 1;
            Box::pin(async move { next })
        }
    }

    async fn no_sleep() {}

    #[tokio::test]
    async fn wait_loop_polls_pending_then_returns_granted() {
        let mut script = scripted(&["pending", "pending", "granted"]);
        let statut = wait_for_approval(|| script.poll(), no_sleep)
            .await
            .expect("granted");
        assert_eq!(statut, "granted");
        assert_eq!(*script.polls.lock().unwrap(), 3, "pending keeps polling");
    }

    #[tokio::test]
    async fn wait_loop_returns_declined_and_expired() {
        let mut script = scripted(&["pending", "declined"]);
        assert_eq!(
            wait_for_approval(|| script.poll(), no_sleep).await.unwrap(),
            "declined"
        );
        let mut script = scripted(&["expired"]);
        assert_eq!(
            wait_for_approval(|| script.poll(), no_sleep).await.unwrap(),
            "expired"
        );
    }

    #[tokio::test]
    async fn wait_loop_propagates_poll_failure() {
        let mut script = PollScript {
            statuts: std::collections::VecDeque::from(vec![
                Ok("pending".to_string()),
                Err(ClientError::Connexion("gateway down".into())),
            ]),
            polls: Arc::new(Mutex::new(0)),
        };
        let err = wait_for_approval(|| script.poll(), no_sleep)
            .await
            .expect_err("a failed poll must not loop forever");
        assert!(err.to_string().contains("gateway down"));
    }

    /// A raw-socket fake gateway: canned bodies in order, paths recorded —
    /// the whole run() flow incl. the second `/api/command` POST is real HTTP.
    async fn fake_gateway(
        bodies: Vec<&'static str>,
    ) -> (String, Arc<Mutex<Vec<String>>>, std::path::PathBuf) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let key_path = std::env::temp_dir().join(format!(
            "agentgate-test-live-key-{}-{}.pem",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let key = PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519).expect("keygen");
        let pem = key.to_openssh(ssh_key::LineEnding::LF).expect("openssh");
        std::fs::write(&key_path, pem.as_bytes()).expect("write key");
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let seen_task = seen.clone();
        tokio::spawn(async move {
            let mut queue = std::collections::VecDeque::from(bodies);
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                // shortcut: one 4 KiB read fits a signed body — read to EOF when bodies grow
                let _ = sock.read(&mut buf).await;
                let head = String::from_utf8_lossy(&buf)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let path = head.split_whitespace().nth(1).unwrap_or("?").to_string();
                seen_task.lock().unwrap().push(path);
                let body = queue
                    .pop_front()
                    .unwrap_or(r#"{"statut":"error","code_retour":9}"#);
                let reply = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });
        (format!("http://{addr}"), seen, key_path)
    }

    #[tokio::test]
    async fn pending_then_granted_relaunches_command_and_executes() {
        let (gateway, seen, key_path) = fake_gateway(vec![
            r#"{"statut":"pending","code_retour":7,"id":"a7f2-9c3d"}"#,
            r#"{"statut":"granted"}"#,
            r#"{"statut":"executed","sortie":"hello","code_retour":0}"#,
        ])
        .await;
        let mut args = args(&key_path);
        args.gateway = gateway;
        let code = run(&args).await.expect("run must resolve");
        assert_eq!(code, 0, "granted → second /api/command executes");
        assert_eq!(
            *seen.lock().unwrap(),
            vec!["/api/command", "/api/status", "/api/command"],
            "pending → poll → relaunch, in order"
        );
        let _ = std::fs::remove_file(key_path);
    }

    #[tokio::test]
    async fn pending_then_declined_exits_six() {
        let (gateway, seen, key_path) = fake_gateway(vec![
            r#"{"statut":"pending","code_retour":7,"id":"a7f2-9c3d"}"#,
            r#"{"statut":"declined"}"#,
        ])
        .await;
        let mut args = args(&key_path);
        args.gateway = gateway;
        // the [approval declined] mark goes to stderr — the code is the proof here
        let code = run(&args).await.expect("declined resolves the wait");
        assert_eq!(code, 6);
        assert_eq!(*seen.lock().unwrap(), vec!["/api/command", "/api/status"]);
        let _ = std::fs::remove_file(key_path);
    }

    #[tokio::test]
    async fn pending_then_expired_exits_seven() {
        let (gateway, seen, key_path) = fake_gateway(vec![
            r#"{"statut":"pending","code_retour":7}"#,
            r#"{"statut":"expired"}"#,
        ])
        .await;
        let mut args = args(&key_path);
        args.gateway = gateway;
        let code = run(&args).await.expect("expired resolves the wait");
        assert_eq!(code, 7);
        assert_eq!(*seen.lock().unwrap(), vec!["/api/command", "/api/status"]);
        let _ = std::fs::remove_file(key_path);
    }

    #[tokio::test]
    async fn post_decision_signs_and_posts_the_callers_body_once() {
        let (gateway, seen, key_path) =
            fake_gateway(vec![r#"{"statut":"granted","code_retour":0}"#]).await;
        let key = load_key(&key_path).expect("real key");
        let client = build_client(None).expect("http client");
        let req = DecisionRequest {
            id: "a7f2-9c3d".into(),
            decision: DecisionKind::Approve,
            decided_by: "operatorA".into(),
            reason: None,
            ts: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        };
        let resp = post_decision(&client, &gateway, &key, &req, "test-operator-token")
            .await
            .expect("decision posted");
        assert_eq!(resp.statut, "granted");
        assert_eq!(resp.code_retour, 0);
        assert_eq!(*seen.lock().unwrap(), vec!["/api/decision"], "posted once");
        let _ = std::fs::remove_file(key_path);
    }

    #[tokio::test]
    async fn executed_response_is_untouched_by_the_wait() {
        let (gateway, seen, key_path) = fake_gateway(vec![
            r#"{"statut":"executed","sortie":"hello","code_retour":0}"#,
        ])
        .await;
        let mut args = args(&key_path);
        args.gateway = gateway;
        assert_eq!(run(&args).await.expect("LSafe-style run"), 0);
        assert_eq!(
            *seen.lock().unwrap(),
            vec!["/api/command"],
            "no poll, no relaunch"
        );
        let _ = std::fs::remove_file(key_path);
    }
}
