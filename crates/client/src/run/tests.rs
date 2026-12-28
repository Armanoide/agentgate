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
        err.to_string().contains("owner-only") || err.to_string().contains("must be owner-only")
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

/// A raw-socket fake gateway: canned bodies in order, paths and request headers
/// recorded — the whole run() flow incl. the second `/api/command` POST is real HTTP.
async fn fake_gateway(
    bodies: Vec<&'static str>,
) -> (
    String,
    Arc<Mutex<Vec<String>>>,
    Arc<Mutex<Vec<String>>>,
    std::path::PathBuf,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let headers = Arc::new(Mutex::new(Vec::<String>::new()));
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
    let headers_task = headers.clone();
    tokio::spawn(async move {
        let mut queue = std::collections::VecDeque::from(bodies);
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            // shortcut: one 4 KiB read fits a signed body — read to EOF when bodies grow
            let _ = sock.read(&mut buf).await;
            let text = String::from_utf8_lossy(&buf);
            let mut lines = text.lines();
            let head = lines.next().unwrap_or("");
            let path = head.split_whitespace().nth(1).unwrap_or("?").to_string();
            seen_task.lock().unwrap().push(path);
            let header_block = lines
                .take_while(|line| !line.is_empty())
                .collect::<Vec<_>>()
                .join("\n");
            headers_task.lock().unwrap().push(header_block);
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
    (format!("http://{addr}"), seen, headers, key_path)
}

fn sent_header<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    headers.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then_some(value.trim())
    })
}

#[tokio::test]
async fn pending_then_granted_relaunches_command_and_executes() {
    let (gateway, seen, _, key_path) = fake_gateway(vec![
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
    let (gateway, seen, _, key_path) = fake_gateway(vec![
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
    let (gateway, seen, _, key_path) = fake_gateway(vec![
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
    let (gateway, seen, headers, key_path) =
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
    let sent = headers.lock().unwrap();
    assert_eq!(
        sent_header(&sent[0], "X-Operator-Token"),
        Some("test-operator-token")
    );
    let _ = std::fs::remove_file(key_path);
}

#[tokio::test]
async fn get_policy_parses_operations_and_sends_host_query() {
    let (gateway, seen, headers, key_path) = fake_gateway(vec![
        r#"{"host":"host1","operations":["restart docker nginx","restart systemctl cron.service"]}"#,
    ])
    .await;
    let client = build_client(None).expect("http client");
    let policy = get_policy(&client, &gateway, "host1", "test-operator-token")
        .await
        .expect("policy");
    assert_eq!(policy.host, "host1");
    assert_eq!(
        policy.operations,
        ["restart docker nginx", "restart systemctl cron.service"]
    );
    assert_eq!(*seen.lock().unwrap(), vec!["/api/policy?host=host1"]);
    let sent = headers.lock().unwrap();
    assert_eq!(
        sent_header(&sent[0], "X-Operator-Token"),
        Some("test-operator-token")
    );
    let _ = std::fs::remove_file(key_path);
}

#[tokio::test]
async fn executed_response_is_untouched_by_the_wait() {
    let (gateway, seen, _, key_path) = fake_gateway(vec![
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
