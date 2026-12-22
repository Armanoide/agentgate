use super::{McpError, RunToolParams};
use ssh_key::PrivateKey;

/// One POST path to the gateway. `client::run` blocks on `/api/status` polling and
/// prints to stdout — both fatal inside a stdio MCP server — so this is the
/// same wire shape minus the wait, delegating signing and parsing to `client`.
pub struct Gateway {
    http: reqwest::Client,
    url: String,
    key: PrivateKey,
    operator_token: Option<String>,
}

impl Gateway {
    pub fn new(url: String, http: reqwest::Client, key: PrivateKey) -> Self {
        Self {
            http,
            url,
            key,
            operator_token: None,
        }
    }

    pub fn with_operator_token(mut self, operator_token: String) -> Self {
        self.operator_token = Some(operator_token);
        self
    }

    /// POST `/api/command` once and return the envelope — no wait, no printing.
    pub(crate) async fn post_command(
        &self,
        args: &RunToolParams,
    ) -> Result<client::CommandResponse, McpError> {
        // shortcut: RunArgs.agent_key/gateway_ca unused by post_command — the
        // key is loaded and TLS was configured when http was built
        let run_args = client::RunArgs {
            gateway: self.url.clone(),
            agent_key: String::new(),
            gateway_ca: None,
            command: args.command.clone(),
            host: args.host.clone(),
            user: args.user.clone(),
        };
        Ok(client::post_command(&self.http, &run_args, &self.key).await?)
    }

    /// POST `/api/decision` once — the operator's round-2 answer, gateway-side
    /// resolved. No store access here, ever.
    pub(crate) async fn post_decision(
        &self,
        body: &client::DecisionRequest,
    ) -> Result<client::DecisionResponse, McpError> {
        let token = self.operator_token.as_deref().ok_or_else(|| {
            McpError::Client(client::ClientError::Usage(
                "missing operator token: set $AGENTGATE_OPERATOR_TOKEN_FILE".into(),
            ))
        })?;
        Ok(client::post_decision(&self.http, &self.url, &self.key, body, token).await?)
    }
}
