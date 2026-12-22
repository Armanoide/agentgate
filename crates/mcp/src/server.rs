use super::render::{deny_reason, final_result, tool_error};
use super::{Gateway, McpError, Pending, RunToolParams, FORM_KEY, TOOL_NAME};
use domain::classification::classify;
use domain::model::Level;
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
use serde::Deserialize;
use serde_json::{json, Value};

/// The MCP server: one `run` tool over the gateway — round 2 answers go
/// through `/api/decision`, so no stores and no gateway config live here.
pub struct AgentGateMcp {
    gateway: Gateway,
    codec: RequestStateCodec,
    /// Advisory $USER at startup — the gateway overrides `decided_by` with its
    /// configured `operator_name`.
    operator: Option<String>,
}

impl AgentGateMcp {
    pub fn new(gateway: Gateway, codec: RequestStateCodec, operator: Option<String>) -> Self {
        Self {
            gateway,
            codec,
            operator,
        }
    }

    /// The two MRTR rounds: no `request_state` asks, a verified one answers.
    pub(super) async fn route_run(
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
        let level = classify(&args.command).level;
        // LReview is *sensitive* (file dumps, secret stores, network egress) — not read-only
        let kind = if level == Level::LReview {
            "sensitive"
        } else {
            "write"
        };
        let message = format!("{} ({level:?}, {kind}) — approve?", args.command);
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
                command: args.command.clone(),
                host: args.host.clone(),
                user: args.user.clone(),
            })
            .map_err(|e| McpError::Seal(e.to_string()))?;
        Ok(InputRequiredResult::new(Some(input_requests), Some(sealed)).into())
    }

    /// Round 2: verify the echoed state, read the decision, answer through the
    /// gateway's `/api/decision` endpoint (guard, pin and TTL enforced there).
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
            // fail-closed: an explicit deny or anything unreadable is a denial
            other => self.deny(&pending, deny_reason(elicit.action, other)).await,
        }
    }

    async fn approve(&self, pending: &Pending) -> Result<CallToolResponse, ErrorData> {
        let operator = self.operator()?;
        let decision = client::DecisionRequest {
            id: pending.id.clone(),
            decision: client::DecisionKind::Approve,
            decided_by: operator.to_string(),
            reason: None,
            ts: client::now_ts(),
        };
        let answer = self
            .gateway
            .post_decision(&decision)
            .await
            .map_err(tool_error)?;
        match answer.statut.as_str() {
            "granted" => {}
            "denied" | "expired" | "refused" => {
                return Err(ErrorData::invalid_params(
                    format!("refused: {}", answer.raison.unwrap_or_default()),
                    None,
                ))
            }
            other => {
                return Err(ErrorData::internal_error(
                    format!("unexpected /api/decision statut: {other}"),
                    None,
                ))
            }
        }
        // The grant is placed — re-submit and let the gateway execute it. A
        // second `pending` would mean the grant did not take: honest error.
        let envelope = self
            .gateway
            .post_command(&RunToolParams {
                command: pending.command.clone(),
                host: pending.host.clone(),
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
        let decision = client::DecisionRequest {
            id: pending.id.clone(),
            decision: client::DecisionKind::Deny,
            decided_by: operator.to_string(),
            reason: Some(reason.into()),
            ts: client::now_ts(),
        };
        let answer = self
            .gateway
            .post_decision(&decision)
            .await
            .map_err(tool_error)?;
        match answer.statut.as_str() {
            "denied" => Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                "denied: {}",
                answer.raison.unwrap_or_default()
            ))])
            .into()),
            "expired" | "refused" => Err(ErrorData::invalid_params(
                format!("refused: {}", answer.raison.unwrap_or_default()),
                None,
            )),
            other => Err(ErrorData::internal_error(
                format!("unexpected /api/decision statut: {other}"),
                None,
            )),
        }
    }

    fn operator(&self) -> Result<&str, ErrorData> {
        self.operator
            .as_deref()
            .ok_or_else(|| ErrorData::internal_error("missing operator identity: set $USER", None))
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
        let schema: std::sync::Arc<rmcp::model::JsonObject> = serde_json::from_value(json!({
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "The shell command to run"},
                "host": {"type": "string", "description": "The target host"},
                "user": {"type": "string", "description": "Target unix user"}
            },
            "required": ["command", "host", "user"]
        }))
        .expect("valid schema");
        let tool = Tool::new(
            TOOL_NAME,
            "Run a command on a target host through the AgentGate gateway. LSafe \
             commands execute immediately; LReview/LDanger commands open a human approval \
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
