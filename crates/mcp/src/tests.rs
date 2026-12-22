use super::{AgentGateMcp, Gateway, RunToolParams, FORM_KEY};
use rmcp::model::{
    CallToolResponse, ElicitRequestParams, ElicitResult, ElicitationAction, InputRequest,
    InputResponses, RequestStateCodec,
};
use serde_json::json;
use ssh_key::{Algorithm, PrivateKey};
use std::os::unix::fs::PermissionsExt;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};
use std::time::{SystemTime, UNIX_EPOCH};

/// Raw-socket fake gateway: canned bodies in order, paths recorded.
async fn fake_gateway(
    bodies: Vec<&'static str>,
) -> (String, Arc<Mutex<Vec<String>>>, std::path::PathBuf) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    // nanos alone collide between parallel tests — pid + seq too (cf. client run.rs)
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let key_path = std::env::temp_dir().join(format!(
        "agentgate-mcp-test-key-{}-{nanos}-{seq}.pem",
        std::process::id()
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
            seen_task
                .lock()
                .unwrap()
                .push(head.split_whitespace().nth(1).unwrap_or("?").to_string());
            let body = queue
                .pop_front()
                .unwrap_or(r#"{"statut":"error","raison":"queue exhausted","code_retour":9}"#);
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

async fn server(
    bodies: Vec<&'static str>,
) -> (AgentGateMcp, Arc<Mutex<Vec<String>>>, std::path::PathBuf) {
    let (url, seen, key_path) = fake_gateway(bodies).await;
    let key = client::load_key(&key_path).expect("key");
    let http = client::build_client(None).expect("http client");
    let mut codec_key = [0u8; 32];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut codec_key);
    let server = AgentGateMcp::new(
        Gateway::new(url, http, key).with_operator_token("test-operator-token".into()),
        RequestStateCodec::try_new(codec_key.to_vec()).expect("codec"),
        Some("operatorA".into()),
    );
    (server, seen, key_path)
}

const PENDING: &str = r#"{"statut":"pending","code_retour":7,"id":"a7f2-9c3d"}"#;
const GRANTED: &str = r#"{"statut":"granted","code_retour":0}"#;

fn params() -> RunToolParams {
    RunToolParams {
        command: "docker restart nginx".into(),
        host: "host1".into(),
        user: "agent".into(),
    }
}

fn form_response(decision: &str) -> InputResponses {
    let elicit =
        ElicitResult::new(ElicitationAction::Accept).with_content(json!({ "decision": decision }));
    [(FORM_KEY.into(), serde_json::to_value(elicit).unwrap())].into()
}

fn text_of(response: &CallToolResponse) -> String {
    let CallToolResponse::Complete(result) = response else {
        panic!("expected a complete result");
    };
    result.content[0].as_text().expect("text").text.clone()
}

/// Round 1's sealed state, ready for a round-2 call.
async fn sealed_state(server: &AgentGateMcp) -> String {
    match server
        .route_run(params(), None, None)
        .await
        .expect("round 1")
    {
        CallToolResponse::InputRequired(r) => r.request_state.expect("sealed state"),
        other => panic!("pending must elicit, got {other:?}"),
    }
}

#[tokio::test]
async fn pending_first_round_returns_input_required_form() {
    let (server, seen, key) = server(vec![PENDING]).await;
    let response = server
        .route_run(params(), None, None)
        .await
        .expect("round 1");
    let CallToolResponse::InputRequired(input_required) = response else {
        panic!("pending must open the form");
    };
    assert_eq!(*seen.lock().unwrap(), vec!["/api/command"]);
    let requests = input_required.input_requests.expect("input requests");
    let InputRequest::Elicitation(elicit) = requests.get(FORM_KEY).expect("form request") else {
        panic!("form must be an elicitation");
    };
    let ElicitRequestParams::FormElicitationParams {
        message,
        requested_schema,
        ..
    } = &elicit.params
    else {
        panic!("form must be form-mode elicitation params");
    };
    assert!(
        message.contains("docker restart nginx"),
        "message carries the command"
    );
    assert!(message.contains("LDanger"), "message carries the level");
    let schema = serde_json::to_value(requested_schema).expect("schema json");
    assert_eq!(
        schema["properties"]["decision"]["enum"],
        json!(["approve", "deny"])
    );
    assert!(input_required.request_state.is_some(), "state rides sealed");
    let _ = std::fs::remove_file(key);
}

#[tokio::test]
async fn executed_first_round_never_elicits() {
    let (server, seen, key) = server(vec![
        r#"{"statut":"executed","sortie":"uid=1000(agent)","code_retour":0}"#,
    ])
    .await;
    let response = server
        .route_run(params(), None, None)
        .await
        .expect("round 1");
    assert_eq!(text_of(&response), "uid=1000(agent)");
    assert_eq!(*seen.lock().unwrap(), vec!["/api/command"]);
    let _ = std::fs::remove_file(key);
}

#[tokio::test]
async fn refused_first_round_is_a_visible_tool_error() {
    let (server, _seen, key) = server(vec![
        r#"{"statut":"refused","raison":"forbidden pattern or blacklisted family","code_retour":6}"#,
    ])
    .await;
    let response = server
        .route_run(params(), None, None)
        .await
        .expect("round 1");
    let CallToolResponse::Complete(result) = response else {
        panic!("refused is final");
    };
    assert!(result.is_error == Some(true), "agent must see the refusal");
    assert!(result.content[0]
        .as_text()
        .unwrap()
        .text
        .contains("forbidden"));
    let _ = std::fs::remove_file(key);
}

#[tokio::test]
async fn approve_round_posts_decision_then_executes() {
    let (server, seen, key) = server(vec![
        PENDING,
        GRANTED,
        r#"{"statut":"executed","sortie":"restarted","code_retour":0}"#,
    ])
    .await;
    let sealed = sealed_state(&server).await;

    let response = server
        .route_run(params(), Some(sealed), Some(form_response("approve")))
        .await
        .expect("round 2");

    assert_eq!(text_of(&response), "restarted");
    assert_eq!(
        *seen.lock().unwrap(),
        vec!["/api/command", "/api/decision", "/api/command"],
        "answer goes through /api/decision, then the granted re-submit"
    );
    let _ = std::fs::remove_file(key);
}

#[tokio::test]
async fn deny_round_posts_decision_and_reports_denied() {
    let (server, seen, key) = server(vec![
        PENDING,
        r#"{"statut":"denied","raison":"denied in approval dialog","code_retour":0}"#,
    ])
    .await;
    let sealed = sealed_state(&server).await;

    let response = server
        .route_run(params(), Some(sealed), Some(form_response("deny")))
        .await
        .expect("round 2");

    assert!(text_of(&response).starts_with("denied:"));
    assert_eq!(*seen.lock().unwrap(), vec!["/api/command", "/api/decision"]);
    let _ = std::fs::remove_file(key);
}

#[tokio::test]
async fn cancelled_form_denies_fail_closed() {
    let (server, seen, key) = server(vec![
        PENDING,
        r#"{"statut":"denied","raison":"cancelled in approval dialog","code_retour":0}"#,
    ])
    .await;
    let sealed = sealed_state(&server).await;

    let cancel: InputResponses = [(
        FORM_KEY.into(),
        serde_json::to_value(ElicitResult::new(ElicitationAction::Cancel)).unwrap(),
    )]
    .into();
    server
        .route_run(params(), Some(sealed), Some(cancel))
        .await
        .expect("round 2");

    assert_eq!(
        *seen.lock().unwrap(),
        vec!["/api/command", "/api/decision"],
        "cancel posts a deny decision"
    );
    let _ = std::fs::remove_file(key);
}

#[tokio::test]
async fn accept_without_readable_decision_denies_fail_closed() {
    let (server, seen, key) = server(vec![
        PENDING,
        r#"{"statut":"denied","raison":"no readable decision — denied","code_retour":0}"#,
    ])
    .await;
    let sealed = sealed_state(&server).await;

    // Accept whose content carries no readable decision — denial, like cancel
    let empty_accept: InputResponses = [(
        FORM_KEY.into(),
        serde_json::to_value(ElicitResult::new(ElicitationAction::Accept).with_content(json!({})))
            .unwrap(),
    )]
    .into();
    server
        .route_run(params(), Some(sealed), Some(empty_accept))
        .await
        .expect("round 2");

    assert_eq!(
        *seen.lock().unwrap(),
        vec!["/api/command", "/api/decision"],
        "unreadable decision posts a deny"
    );
    let _ = std::fs::remove_file(key);
}

#[tokio::test]
async fn expired_answer_is_a_visible_refusal() {
    let (server, seen, key) = server(vec![
        PENDING,
        r#"{"statut":"expired","raison":"request expired — resubmit the command","code_retour":6}"#,
    ])
    .await;
    let sealed = sealed_state(&server).await;

    let err = server
        .route_run(params(), Some(sealed), Some(form_response("approve")))
        .await
        .expect_err("expired answer must refuse");

    assert!(err.message.contains("expired"), "honest text: {err:?}");
    // no re-submit after a refused decision
    assert_eq!(*seen.lock().unwrap(), vec!["/api/command", "/api/decision"]);
    let _ = std::fs::remove_file(key);
}

#[tokio::test]
async fn pending_without_id_is_a_round_one_error() {
    let (server, _seen, key) = server(vec![r#"{"statut":"pending","code_retour":7}"#]).await;
    let err = server
        .route_run(params(), None, None)
        .await
        .expect_err("no id — no form, no silent hang");
    assert!(err.message.contains("pending without a request id"));
    let _ = std::fs::remove_file(key);
}

#[tokio::test]
async fn tampered_request_state_is_rejected() {
    let (server, _seen, key) = server(vec![]).await;
    let err = server
        .route_run(
            params(),
            Some("rs1.tampered".into()),
            Some(form_response("approve")),
        )
        .await
        .expect_err("forged state must not reach the gateway");
    assert!(err.message.contains("tampered or unknown request state"));
    let _ = std::fs::remove_file(key);
}

#[tokio::test]
async fn missing_operator_identity_refuses_the_answer_round() {
    let (url, seen, key_path) = fake_gateway(vec![PENDING]).await;
    let key = client::load_key(&key_path).expect("key");
    let mut codec_key = [0u8; 32];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut codec_key);
    let server = AgentGateMcp::new(
        Gateway::new(url, client::build_client(None).expect("http"), key),
        RequestStateCodec::try_new(codec_key.to_vec()).expect("codec"),
        None,
    );
    let sealed = sealed_state(&server).await;

    let err = server
        .route_run(params(), Some(sealed), Some(form_response("approve")))
        .await
        .expect_err("no identity — no approval");
    assert!(err.message.contains("missing operator identity"));
    assert_eq!(
        *seen.lock().unwrap(),
        vec!["/api/command"],
        "no /api/decision without an operator"
    );
    let _ = std::fs::remove_file(key_path);
}

#[tokio::test]
async fn missing_operator_token_refuses_the_answer_round() {
    let (url, seen, key_path) = fake_gateway(vec![PENDING]).await;
    let key = client::load_key(&key_path).expect("key");
    let mut codec_key = [0u8; 32];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut codec_key);
    let server = AgentGateMcp::new(
        Gateway::new(url, client::build_client(None).expect("http"), key),
        RequestStateCodec::try_new(codec_key.to_vec()).expect("codec"),
        Some("operatorA".into()),
    );
    let sealed = sealed_state(&server).await;

    let err = server
        .route_run(params(), Some(sealed), Some(form_response("approve")))
        .await
        .expect_err("no operator token — no approval");
    assert!(err.message.contains("missing operator token"), "{err:?}");
    assert_eq!(
        *seen.lock().unwrap(),
        vec!["/api/command"],
        "no /api/decision without an operator token"
    );
    let _ = std::fs::remove_file(key_path);
}
