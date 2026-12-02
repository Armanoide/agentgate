//! `agentgate-mcp` — MCP front for the command-run flow. Thin framing only:
//! classification, grants and enforcement stay gateway-side; the approval
//! answer reuses the CLI's `run_approve`/`run_deny` path over the same stores.
//!
//! The approval dialog uses the modern MRTR pattern (protocol `2026-07-28`):
//! round 1 POSTs `/command`; a `pending` envelope answers `inputRequired`
//! with one form elicitation (approve/deny) plus an HMAC-sealed `requestState`.
//! The client renders the form and retries; round 2 verifies the state, then
//! places the grant (approve) or journals the denial (deny) and re-POSTs.

use rmcp::{
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ElicitRequest,
        ElicitRequestParams, ElicitResult, ElicitationAction, ErrorData, InputRequest,
        InputRequests, InputRequiredResult, InputResponses, ListToolsResult,
        PaginatedRequestParams, ProtocolVersion, RequestStateCodec, ServerCapabilities,
        ServerConfig, Tool,
    },
    service::{RequestContext, RoleServer},
    ServerHandler,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use ssh_key::PrivateKey;
use std::sync::Arc;

use engine::classification::classify;
use engine::config::GatewayConfig;
use engine::model::Level;
use engine::ports::{ApprovalStore, GrantStore, LogStore};

mod error;

pub use error::McpError;

/// The single tool the server exposes.
pub const TOOL_NAME: &str = "run";

/// The key under which the approval form rides in `inputRequests`/`inputResponses`.
pub const FORM_KEY: &str = "form";

/// Tool arguments, as the agent sends them.
#[derive(Debug, Deserialize)]
pub struct RunToolParams {
    /// The shell command to run on the target.
    pub commande: String,
    /// The target host.
    pub cible: String,
    /// Target unix user.
    pub user: String,
}

/// The progress the server carries across the MRTR round-trip, sealed into
/// `requestState` (untrusted client echo — HMAC-verified on the way back).
#[derive(Debug, Serialize, Deserialize)]
pub struct Pending {
    pub id: String,
    pub commande: String,
    pub cible: String,
    pub user: String,
}

/// One POST path to the gateway. `client::run` blocks on `/status` polling and
/// prints to stdout — both fatal inside a stdio MCP server — so this is the
/// same wire shape minus the wait, delegating signing and parsing to `client`.
pub struct Gateway {
    http: reqwest::Client,
    url: String,
    key: PrivateKey,
}

impl Gateway {
    pub fn new(url: String, http: reqwest::Client, key: PrivateKey) -> Self {
        Self { http, url, key }
    }

    /// POST `/command` once and return the envelope — no wait, no printing.
    pub async fn post_command(
        &self,
        args: &RunToolParams,
    ) -> Result<client::CommandResponse, McpError> {
        // shortcut: RunArgs.agent_key/gateway_ca unused by post_command — the
        // key is loaded and TLS was configured when http was built
        let run_args = client::RunArgs {
            gateway: self.url.clone(),
            agent_key: String::new(),
            gateway_ca: None,
            commande: args.commande.clone(),
            cible: args.cible.clone(),
            user: args.user.clone(),
        };
        Ok(client::post_command(&self.http, &run_args, &self.key).await?)
    }
}

/// The MCP server: one `run` tool over the gateway + the CLI's approval stores.
pub struct AgentGateMcp {
    gateway: Gateway,
    config: GatewayConfig,
    approvals: Arc<dyn ApprovalStore>,
    grants: Arc<dyn GrantStore>,
    logs: Arc<dyn LogStore>,
    codec: RequestStateCodec,
    /// The human who answers the form ($USER at startup) — journaled as decided_by.
    operator: Option<String>,
}

impl AgentGateMcp {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        gateway: Gateway,
        config: GatewayConfig,
        approvals: Arc<dyn ApprovalStore>,
        grants: Arc<dyn GrantStore>,
        logs: Arc<dyn LogStore>,
        codec: RequestStateCodec,
        operator: Option<String>,
    ) -> Self {
        Self {
            gateway,
            config,
            approvals,
            grants,
            logs,
            codec,
            operator,
        }
    }

    /// The two MRTR rounds: no `request_state` asks, a verified one answers.
    async fn route_run(
        &self,
        args: RunToolParams,
        sealed: Option<String>,
        responses: Option<InputResponses>,
    ) -> Result<CallToolResponse, ErrorData> {
        match sealed {
            None => self.ask(&args).await,
            Some(sealed) => self.answer(&sealed, responses).await,
        }
    }

    /// Round 1: submit; `pending` opens the approval form, anything else is final.
    async fn ask(&self, args: &RunToolParams) -> Result<CallToolResponse, ErrorData> {
        let envelope = self.gateway.post_command(args).await.map_err(tool_error)?;
        match envelope.statut.as_str() {
            "pending" => {
                let Some(id) = envelope.id else {
                    return Err(ErrorData::internal_error(
                        "gateway returned pending without a request id",
                        None,
                    ));
                };
                self.input_required(&id, args).map_err(tool_error)
            }
            _ => final_result(&envelope),
        }
    }

    fn input_required(&self, id: &str, args: &RunToolParams) -> Result<CallToolResponse, McpError> {
        // classify is display-only here — enforcement re-reads the request store-side
        let level = classify(&args.commande).level;
        // L2 is *sensitive* (file dumps, secret stores, network egress) — not read-only
        let kind = if level == Level::L2 {
            "sensitive"
        } else {
            "write"
        };
        let message = format!("{} ({level:?}, {kind}) — approve?", args.commande);
        let mut input_requests = InputRequests::new();
        input_requests.insert(
            FORM_KEY.into(),
            InputRequest::Elicitation(ElicitRequest::new(
                ElicitRequestParams::FormElicitationParams {
                    meta: None,
                    message,
                    requested_schema: serde_json::from_value(json!({
                        "type": "object",
                        "properties": {
                            "decision": {
                                "type": "string",
                                "enum": ["approve", "deny"],
                                "description": "Approve or deny this command"
                            }
                        },
                        "required": ["decision"]
                    }))
                    .expect("valid schema"),
                },
            )),
        );
        let sealed = self
            .codec
            .seal_json(&Pending {
                id: id.into(),
                commande: args.commande.clone(),
                cible: args.cible.clone(),
                user: args.user.clone(),
            })
            .map_err(|e| McpError::Seal(e.to_string()))?;
        Ok(InputRequiredResult::new(Some(input_requests), Some(sealed)).into())
    }

    /// Round 2: verify the echoed state, read the decision, act through the
    /// CLI's own approve/deny flows (guard + TTL enforced inside them).
    async fn answer(
        &self,
        sealed: &str,
        responses: Option<InputResponses>,
    ) -> Result<CallToolResponse, ErrorData> {
        let pending: Pending = self
            .codec
            .open_json(sealed)
            .map_err(|_| ErrorData::invalid_params("tampered or unknown request state", None))?;
        let response = responses
            .as_ref()
            .and_then(|r| r.get(FORM_KEY))
            .ok_or_else(|| ErrorData::invalid_params("missing approval response", None))?;
        let elicit = ElicitResult::deserialize(response)
            .map_err(|_| ErrorData::invalid_params("invalid approval response", None))?;
        let decision = if elicit.action == ElicitationAction::Accept {
            elicit.content.as_ref().and_then(|c| c["decision"].as_str())
        } else {
            None
        };
        match decision {
            Some("approve") => self.approve(&pending).await,
            // fail-closed: decline, cancel and anything unreadable are denials
            _ => {
                let reason = match elicit.action {
                    ElicitationAction::Decline => "declined in approval dialog",
                    ElicitationAction::Cancel => "cancelled in approval dialog",
                    _ => "no readable decision — denied",
                };
                self.deny(&pending, reason).await
            }
        }
    }

    async fn approve(&self, pending: &Pending) -> Result<CallToolResponse, ErrorData> {
        let operator = self.operator()?;
        let scope = cli::resolve_scope(
            &*self.approvals,
            "approve",
            std::slice::from_ref(&pending.id),
        )
        .await
        .map_err(|e| report(&e))?;
        let (_, agent, family, host) = scope;
        let pin = self.pinned(&host)?;
        let args = cli::ApproveArgs {
            agent: agent.clone(),
            family: family.clone(),
            host: host.clone(),
        };
        cli::run_approve(
            &*self.approvals,
            &*self.grants,
            &*self.logs,
            &args,
            &pin,
            operator,
        )
        .await
        .map_err(|e| report(&e))?;
        // The grant is placed — re-submit and let the gateway execute it. A
        // second `pending` would mean the grant did not take: honest error.
        let envelope = self
            .gateway
            .post_command(&RunToolParams {
                commande: pending.commande.clone(),
                cible: pending.cible.clone(),
                user: pending.user.clone(),
            })
            .await
            .map_err(tool_error)?;
        match envelope.statut.as_str() {
            "pending" => Err(ErrorData::internal_error(
                "still pending after approval — resubmit the command",
                None,
            )),
            _ => final_result(&envelope),
        }
    }

    async fn deny(&self, pending: &Pending, reason: &str) -> Result<CallToolResponse, ErrorData> {
        let operator = self.operator()?;
        let (_, agent, family, host) =
            cli::resolve_scope(&*self.approvals, "deny", std::slice::from_ref(&pending.id))
                .await
                .map_err(|e| report(&e))?;
        let pin = self.pinned(&host)?;
        let args = cli::DenyArgs {
            agent,
            family,
            host,
            reason: reason.into(),
        };
        let message = cli::run_deny(&*self.approvals, &*self.logs, &args, &pin, operator)
            .await
            .map_err(|e| report(&e))?;
        Ok(CallToolResult::error(vec![ContentBlock::text(message)]).into())
    }

    fn operator(&self) -> Result<&str, ErrorData> {
        self.operator
            .as_deref()
            .ok_or_else(|| ErrorData::internal_error("missing operator identity: set $USER", None))
    }

    fn pinned(&self, host: &str) -> Result<String, ErrorData> {
        self.config
            .hosts
            .iter()
            .find(|h| h.host == host)
            .map(|h| h.host_key.clone())
            .filter(|key| !key.is_empty())
            .ok_or_else(|| {
                ErrorData::invalid_params(
                    format!("host {host} not pinned in config — refusing"),
                    None,
                )
            })
    }
}

impl ServerHandler for AgentGateMcp {
    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::new(ServerCapabilities::builder().enable_tools().build());
        // inputRequired is only valid from this protocol version
        info.protocol_version = ProtocolVersion::V_2026_07_28;
        info
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let schema: Arc<rmcp::model::JsonObject> = serde_json::from_value(json!({
            "type": "object",
            "properties": {
                "commande": {"type": "string", "description": "The shell command to run"},
                "cible": {"type": "string", "description": "The target host"},
                "user": {"type": "string", "description": "Target unix user"}
            },
            "required": ["commande", "cible", "user"]
        }))
        .expect("valid schema");
        let tool = Tool::new(
            TOOL_NAME,
            "Run a command on a target host through the AgentGate gateway. L1 \
             commands execute immediately; L2/L3 commands open a human approval \
             dialog before they run.",
            schema,
        );
        Ok(ListToolsResult::with_all_items(vec![tool]))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        if request.name != TOOL_NAME {
            return Err(ErrorData::invalid_params(
                format!("unknown tool: {}", request.name),
                None,
            ));
        }
        let args: RunToolParams = serde_json::from_value(Value::Object(
            request.arguments.unwrap_or_default(),
        ))
        .map_err(|e| ErrorData::invalid_params(format!("invalid run arguments: {e}"), None))?;
        self.route_run(args, request.request_state, request.input_responses)
            .await
    }
}

/// The terminal statuts both rounds share — `pending` belongs to the caller:
/// round 1 elicits, round 2 must never see it.
fn final_result(envelope: &client::CommandResponse) -> Result<CallToolResponse, ErrorData> {
    match envelope.statut.as_str() {
        "executed" => {
            Ok(CallToolResult::success(vec![ContentBlock::text(render(envelope))]).into())
        }
        "refused" | "error" => {
            Ok(CallToolResult::error(vec![ContentBlock::text(render(envelope))]).into())
        }
        other => Err(ErrorData::internal_error(
            format!("unexpected gateway statut: {other}"),
            None,
        )),
    }
}

/// The user-visible outcome text: output, then reason, then exit code when nonzero.
fn render(envelope: &client::CommandResponse) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(sortie) = &envelope.sortie {
        if !sortie.is_empty() {
            parts.push(sortie.clone());
        }
    }
    if let Some(raison) = &envelope.raison {
        if !raison.is_empty() {
            parts.push(raison.clone());
        }
    }
    if parts.is_empty() {
        format!("(no output) exit code {}", envelope.code_retour)
    } else if envelope.statut == "executed" && envelope.code_retour != 0 {
        parts.push(format!("exit code {}", envelope.code_retour));
        parts.join("\n")
    } else {
        parts.join("\n")
    }
}

/// A tool-level error the agent must see (gateway down, store failure…).
fn tool_error(error: impl std::fmt::Display) -> ErrorData {
    ErrorData::internal_error(error.to_string(), None)
}

fn report(error: &cli::ApproveError) -> ErrorData {
    match error {
        cli::ApproveError::Refused(reason) => {
            ErrorData::invalid_params(format!("refused: {reason}"), None)
        }
        other => tool_error(other.message()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engine::model::{ApprovalRequest, DecisionOutcome, Level};
    use fakes::{FakeApprovalStore, FakeClock, FakeGrantStore, FakeLogStore};
    use ssh_key::Algorithm;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    };
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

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

    fn config() -> GatewayConfig {
        GatewayConfig::from_toml(
            r#"
listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "postgres://127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/tmp/agentgate-test.sock"

[[hosts]]
host = "machineA"
host_key = "ssh-ed25519 AAAA machineA"
"#,
        )
        .expect("config")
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
            Gateway::new(url, http, key),
            config(),
            Arc::new(FakeApprovalStore::default()),
            Arc::new(FakeGrantStore::default()),
            Arc::new(FakeLogStore::default()),
            RequestStateCodec::try_new(codec_key.to_vec()).expect("codec"),
            Some("operatorA".into()),
        );
        (server, seen, key_path)
    }

    /// Same server but with fakes the test keeps handles to.
    async fn server_with_fakes(
        bodies: Vec<&'static str>,
        clock: Arc<FakeClock>,
    ) -> (
        AgentGateMcp,
        Arc<FakeApprovalStore>,
        Arc<FakeGrantStore>,
        Arc<FakeLogStore>,
        std::path::PathBuf,
    ) {
        let (url, _seen, key_path) = fake_gateway(bodies).await;
        let key = client::load_key(&key_path).expect("key");
        let http = client::build_client(None).expect("http client");
        let mut codec_key = [0u8; 32];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut codec_key);
        let approvals = Arc::new(FakeApprovalStore::with_clock(clock));
        let grants = Arc::new(FakeGrantStore::default());
        let logs = Arc::new(FakeLogStore::default());
        let server = AgentGateMcp::new(
            Gateway::new(url, http, key),
            config(),
            approvals.clone(),
            grants.clone(),
            logs.clone(),
            RequestStateCodec::try_new(codec_key.to_vec()).expect("codec"),
            Some("operatorA".into()),
        );
        (server, approvals, grants, logs, key_path)
    }

    const PENDING: &str = r#"{"statut":"pending","code_retour":7,"id":"a7f2-9c3d"}"#;

    fn params() -> RunToolParams {
        RunToolParams {
            commande: "docker restart nginx".into(),
            cible: "machineA".into(),
            user: "agent".into(),
        }
    }

    fn request(id: &str) -> ApprovalRequest {
        ApprovalRequest {
            id: Some(id.into()),
            agent: "harnessA".into(),
            target_host: "machineA".into(),
            family: "docker restart".into(),
            level: Level::L3,
            command_raw: "docker restart nginx".into(),
            host_key: "ssh-ed25519 AAAA machineA".into(),
        }
    }

    async fn open_request(approvals: &FakeApprovalStore, id: &str) {
        approvals
            .create(&request(id), Duration::from_secs(300))
            .await
            .expect("create");
        approvals
            .mapping_create(id, "harnessA", "docker restart", "machineA")
            .await
            .expect("mapping");
    }

    fn form_response(decision: &str) -> InputResponses {
        let elicit = ElicitResult::new(ElicitationAction::Accept)
            .with_content(json!({ "decision": decision }));
        [(FORM_KEY.into(), serde_json::to_value(elicit).unwrap())].into()
    }

    fn text_of(response: &CallToolResponse) -> String {
        let CallToolResponse::Complete(result) = response else {
            panic!("expected a complete result");
        };
        result.content[0].as_text().expect("text").text.clone()
    }

    #[tokio::test]
    async fn pending_first_round_returns_input_required_form() {
        let (server, seen, key) = server(vec![
            r#"{"statut":"pending","code_retour":7,"id":"a7f2-9c3d"}"#,
        ])
        .await;
        let response = server
            .route_run(params(), None, None)
            .await
            .expect("round 1");
        let CallToolResponse::InputRequired(input_required) = response else {
            panic!("pending must open the form");
        };
        assert_eq!(*seen.lock().unwrap(), vec!["/command"]);
        let requests = input_required.input_requests.expect("input requests");
        let InputRequest::Elicitation(elicit) = requests.get(FORM_KEY).expect("form request")
        else {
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
        assert!(message.contains("L3"), "message carries the level");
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
        assert_eq!(*seen.lock().unwrap(), vec!["/command"]);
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
    async fn approve_round_places_grant_executes_and_closes_ask() {
        let clock = Arc::new(FakeClock::default());
        let (server, approvals, grants, logs, key) = server_with_fakes(
            vec![
                PENDING,
                r#"{"statut":"executed","sortie":"restarted","code_retour":0}"#,
            ],
            clock,
        )
        .await;
        open_request(&approvals, "a7f2-9c3d").await;

        let sealed = match server
            .route_run(params(), None, None)
            .await
            .expect("round 1")
        {
            CallToolResponse::InputRequired(r) => r.request_state.expect("sealed state"),
            other => panic!("pending must elicit, got {other:?}"),
        };
        let response = server
            .route_run(params(), Some(sealed), Some(form_response("approve")))
            .await
            .expect("round 2");

        assert_eq!(text_of(&response), "restarted");
        assert!(
            grants
                .check("harnessA", "docker restart", "machineA")
                .await
                .unwrap()
                .is_some(),
            "grant placed"
        );
        let decisions = logs.decisions();
        assert_eq!(decisions.len(), 1);
        assert_eq!(decisions[0].outcome, DecisionOutcome::Approved);
        assert_eq!(decisions[0].decided_by, "operatorA");
        assert!(approvals
            .get("harnessA", "docker restart", "machineA")
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            approvals.mapping_get("a7f2-9c3d").await.unwrap(),
            None,
            "id is dead"
        );
        let _ = std::fs::remove_file(key);
    }

    #[tokio::test]
    async fn deny_round_journals_denial_and_closes_ask() {
        let clock = Arc::new(FakeClock::default());
        let (server, approvals, grants, logs, key) = server_with_fakes(vec![PENDING], clock).await;
        open_request(&approvals, "a7f2-9c3d").await;

        let sealed = match server
            .route_run(params(), None, None)
            .await
            .expect("round 1")
        {
            CallToolResponse::InputRequired(r) => r.request_state.expect("sealed state"),
            other => panic!("pending must elicit, got {other:?}"),
        };
        let response = server
            .route_run(params(), Some(sealed), Some(form_response("deny")))
            .await
            .expect("round 2");

        assert!(text_of(&response).starts_with("denied:"));
        let decisions = logs.decisions();
        assert_eq!(decisions.len(), 1);
        assert_eq!(decisions[0].outcome, DecisionOutcome::Denied);
        assert_eq!(decisions[0].decided_by, "operatorA");
        assert!(
            grants
                .check("harnessA", "docker restart", "machineA")
                .await
                .unwrap()
                .is_none(),
            "no grant on denial"
        );
        assert!(approvals
            .get("harnessA", "docker restart", "machineA")
            .await
            .unwrap()
            .is_none());
        let _ = std::fs::remove_file(key);
    }

    #[tokio::test]
    async fn cancelled_form_denies_fail_closed() {
        let clock = Arc::new(FakeClock::default());
        let (server, approvals, grants, logs, key) = server_with_fakes(vec![PENDING], clock).await;
        open_request(&approvals, "a7f2-9c3d").await;

        let sealed = match server
            .route_run(params(), None, None)
            .await
            .expect("round 1")
        {
            CallToolResponse::InputRequired(r) => r.request_state.expect("sealed state"),
            other => panic!("pending must elicit, got {other:?}"),
        };
        let cancel: InputResponses = [(
            FORM_KEY.into(),
            serde_json::to_value(ElicitResult::new(ElicitationAction::Cancel)).unwrap(),
        )]
        .into();
        server
            .route_run(params(), Some(sealed), Some(cancel))
            .await
            .expect("round 2");

        assert_eq!(logs.decisions()[0].outcome, DecisionOutcome::Denied);
        assert_eq!(
            logs.decisions()[0].reason,
            Some("cancelled in approval dialog".into())
        );
        assert!(grants
            .check("harnessA", "docker restart", "machineA")
            .await
            .unwrap()
            .is_none());
        let _ = std::fs::remove_file(key);
    }

    #[tokio::test]
    async fn accept_without_readable_decision_denies_fail_closed() {
        let clock = Arc::new(FakeClock::default());
        let (server, approvals, grants, logs, key) = server_with_fakes(vec![PENDING], clock).await;
        open_request(&approvals, "a7f2-9c3d").await;

        let sealed = match server
            .route_run(params(), None, None)
            .await
            .expect("round 1")
        {
            CallToolResponse::InputRequired(r) => r.request_state.expect("sealed state"),
            other => panic!("pending must elicit, got {other:?}"),
        };
        // Accept whose content carries no readable decision — denial, like cancel
        let empty_accept: InputResponses = [(
            FORM_KEY.into(),
            serde_json::to_value(
                ElicitResult::new(ElicitationAction::Accept).with_content(json!({})),
            )
            .unwrap(),
        )]
        .into();
        server
            .route_run(params(), Some(sealed), Some(empty_accept))
            .await
            .expect("round 2");

        assert_eq!(logs.decisions()[0].outcome, DecisionOutcome::Denied);
        assert_eq!(
            logs.decisions()[0].reason,
            Some("no readable decision — denied".into())
        );
        assert!(grants
            .check("harnessA", "docker restart", "machineA")
            .await
            .unwrap()
            .is_none());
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
    async fn unpinned_host_refuses_approval_without_grant() {
        let (url, _seen, key_path) = fake_gateway(vec![PENDING]).await;
        let key = client::load_key(&key_path).expect("key");
        // machineA is listed but its pin is empty — the guard must refuse, not sign blank
        let config = GatewayConfig::from_toml(
            r#"
listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "postgres://127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/tmp/agentgate-test.sock"

[[hosts]]
host = "machineA"
host_key = ""
"#,
        )
        .expect("config");
        let approvals = Arc::new(FakeApprovalStore::default());
        open_request(&approvals, "a7f2-9c3d").await;
        let grants = Arc::new(FakeGrantStore::default());
        let logs = Arc::new(FakeLogStore::default());
        let mut codec_key = [0u8; 32];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut codec_key);
        let server = AgentGateMcp::new(
            Gateway::new(url, client::build_client(None).expect("http"), key),
            config,
            approvals.clone(),
            grants.clone(),
            logs.clone(),
            RequestStateCodec::try_new(codec_key.to_vec()).expect("codec"),
            Some("operatorA".into()),
        );

        let sealed = match server
            .route_run(params(), None, None)
            .await
            .expect("round 1")
        {
            CallToolResponse::InputRequired(r) => r.request_state.expect("sealed state"),
            other => panic!("pending must elicit, got {other:?}"),
        };
        let err = server
            .route_run(params(), Some(sealed), Some(form_response("approve")))
            .await
            .expect_err("unpinned host must refuse approval");

        assert!(
            err.message.contains("not pinned"),
            "visible refusal: {err:?}"
        );
        assert!(grants
            .check("harnessA", "docker restart", "machineA")
            .await
            .unwrap()
            .is_none());
        assert!(logs.decisions().is_empty(), "refused before any journaling");
        let _ = std::fs::remove_file(key_path);
    }

    #[tokio::test]
    async fn stale_answer_refuses_and_places_no_grant() {
        let clock = Arc::new(FakeClock::default());
        let (server, approvals, grants, logs, key) = server_with_fakes(
            vec![
                PENDING,
                r#"{"statut":"executed","sortie":"never","code_retour":0}"#,
            ],
            clock.clone(),
        )
        .await;
        open_request(&approvals, "a7f2-9c3d").await;

        let sealed = match server
            .route_run(params(), None, None)
            .await
            .expect("round 1")
        {
            CallToolResponse::InputRequired(r) => r.request_state.expect("sealed state"),
            other => panic!("pending must elicit, got {other:?}"),
        };
        clock.advance(Duration::from_secs(301));
        let err = server
            .route_run(params(), Some(sealed), Some(form_response("approve")))
            .await
            .expect_err("stale answer must refuse");

        assert!(
            err.message.contains("expired"),
            "honest expiry text: {err:?}"
        );
        assert!(grants
            .check("harnessA", "docker restart", "machineA")
            .await
            .unwrap()
            .is_none());
        assert_eq!(logs.decisions()[0].outcome, DecisionOutcome::Expired);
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
            .expect_err("forged state must not reach the stores");
        assert!(err.message.contains("tampered or unknown request state"));
        let _ = std::fs::remove_file(key);
    }

    #[tokio::test]
    async fn missing_operator_identity_refuses_the_answer_round() {
        let clock = Arc::new(FakeClock::default());
        let (url, _seen, key_path) = fake_gateway(vec![PENDING]).await;
        let key = client::load_key(&key_path).expect("key");
        let mut codec_key = [0u8; 32];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut codec_key);
        let approvals = Arc::new(FakeApprovalStore::with_clock(clock));
        open_request(&approvals, "a7f2-9c3d").await;
        let server = AgentGateMcp::new(
            Gateway::new(url, client::build_client(None).expect("http"), key),
            config(),
            approvals.clone(),
            Arc::new(FakeGrantStore::default()),
            Arc::new(FakeLogStore::default()),
            RequestStateCodec::try_new(codec_key.to_vec()).expect("codec"),
            None,
        );
        let sealed = match server
            .route_run(params(), None, None)
            .await
            .expect("round 1")
        {
            CallToolResponse::InputRequired(r) => r.request_state.expect("sealed state"),
            other => panic!("pending must elicit, got {other:?}"),
        };
        let err = server
            .route_run(params(), Some(sealed), Some(form_response("approve")))
            .await
            .expect_err("no identity — no approval");
        assert!(err.message.contains("missing operator identity"));
        assert!(
            approvals
                .get("harnessA", "docker restart", "machineA")
                .await
                .unwrap()
                .is_some(),
            "ask stays open"
        );
        let _ = std::fs::remove_file(key_path);
    }

    #[test]
    fn render_carries_sortie_then_raison_then_exit_code() {
        let envelope = client::CommandResponse {
            statut: "executed".into(),
            sortie: Some("out".into()),
            raison: None,
            id: None,
            code_retour: 1,
        };
        assert_eq!(render(&envelope), "out\nexit code 1");
        let envelope = client::CommandResponse {
            statut: "executed".into(),
            sortie: None,
            raison: None,
            id: None,
            code_retour: 0,
        };
        assert_eq!(render(&envelope), "(no output) exit code 0");
    }
}
