//! Agent-facing API front. One thin handler per request: signature auth →
//! classify → policy → fakes → redact → journal → respond. Classification,
//! policy and redaction stay pure in core; only wiring lives here.

use crate::auth::{authenticate, RegisteredKey};
use agentgate_core::classification::{classify, Classification};
use agentgate_core::config::GatewayConfig;
use agentgate_core::error::CoreError;
use agentgate_core::model::{
    ApprovalRequest, Command, CommandRecord, CommandStatus, ExitCode, Level,
};
use agentgate_core::policy::{Decision, PolicyCheck, Refusal};
use agentgate_core::ports::{ApprovalStore, CredsProvider, GrantStore, LogStore, TargetExecutor};
use agentgate_core::redact::redact_secrets;
use agentgate_core::request::REQUEST_TTL;
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Json, Response},
    routing::post,
    Router,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::SystemTime;

/// Everything the handler needs: parsed config, registered keys and the
/// ports. The `FakeLogStore` is shared via `Arc` so tests can read the
/// journal after the request completes.
#[derive(Clone)]
pub struct AppState {
    pub config: GatewayConfig,
    pub keys: Vec<RegisteredKey>,
    pub creds: Arc<dyn CredsProvider>,
    pub targets: Arc<dyn TargetExecutor>,
    pub logs: Arc<dyn LogStore>,
    pub grants: Arc<dyn GrantStore>,
    pub requests: Arc<dyn ApprovalStore>,
}

/// Wire format — French field names as the contract documents.
#[derive(Debug, Deserialize)]
struct CommandRequest {
    pub commande: String,
    pub cible: String,
    pub user: String,
}

/// Response envelope: `statut` is the gateway outcome (executed/refused/pending/
/// error); `code_retour` is the command outcome — target exit code when executed,
/// semantic 6/7/9 on gateway-level outcomes. A target exiting 6/7/9 is told apart
/// by `statut`.
#[derive(Debug, Serialize)]
struct CommandResponse {
    statut: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    sortie: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    raison: Option<String>,
    code_retour: i32,
}

fn json_response(
    statut: &'static str,
    sortie: Option<String>,
    raison: Option<String>,
    code_retour: i32,
) -> Response {
    Json(CommandResponse {
        statut,
        sortie,
        raison,
        code_retour,
    })
    .into_response()
}

async fn submit_command(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let signature_header = headers
        .get("X-Agent-Signature")
        .and_then(|value| value.to_str().ok());

    let agent = match authenticate(&state.keys, &body, signature_header) {
        Ok(agent) => agent,
        Err(reason) => {
            // No truthful identity — the request is not journaled.
            tracing::warn!(reason, "signature auth refused");
            return json_response("refused", None, Some(reason), ExitCode::Refused.code());
        }
    };

    let req: CommandRequest = match serde_json::from_slice(&body) {
        Ok(req) => req,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(CommandResponse {
                    statut: "error",
                    sortie: None,
                    raison: Some("malformed request body".into()),
                    code_retour: ExitCode::Refused.code(),
                }),
            )
                .into_response();
        }
    };

    let classification = classify(&req.commande);
    // L1 never needs a grant. L2/L3 read the store: a Redis failure is
    // fail-closed — the command must not degrade to "no grant" silently.
    let has_grant = if classification.level == Level::L1 {
        false
    } else {
        match state
            .grants
            .check(&agent, &classification.family, &req.cible)
            .await
        {
            Ok(Some(_)) => true,
            Ok(None) => false,
            Err(e) => return execution_error("grant check", e),
        }
    };
    let decision = state.config.evaluate(&PolicyCheck {
        agent: &agent,
        target_host: &req.cible,
        family: &classification.family,
        command: &req.commande,
        level: classification.level,
        has_grant,
        // the auth signature proves identity, not approval — no signer signature yet
        has_signature: false,
    });

    match &decision {
        Decision::Execute => {
            if classification.level == Level::L1 {
                execute_and_journal(&state, &agent, &req, &classification).await
            } else {
                // L2/L3 with a grant: the signer is not wired yet — the
                // command must never execute without it. The refusal is
                // audited like any other denial.
                let denied = append_record(
                    &state,
                    &agent,
                    &req,
                    &classification,
                    CommandStatus::Denied,
                    None,
                )
                .await;
                if let Err(e) = denied {
                    return execution_error("journal", e);
                }
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(CommandResponse {
                        statut: "error",
                        sortie: None,
                        raison: Some("signer not wired".into()),
                        code_retour: ExitCode::SshError.code(),
                    }),
                )
                    .into_response()
            }
        }
        Decision::ApprovalRequired => {
            // Journal first: every submission lands in the audit trail even
            // if the request store is down — the attempt is the auditable
            // event. A journaled pending row can outlive a request that never
            // landed; an auditor reads it as an attempt, not an open request.
            if let Err(e) = append_record(
                &state,
                &agent,
                &req,
                &classification,
                CommandStatus::Pending,
                None,
            )
            .await
            {
                return execution_error("journal", e);
            }
            let request = ApprovalRequest {
                agent: agent.to_string(),
                target_host: req.cible.clone(),
                family: classification.family.clone(),
                level: classification.level,
                command_raw: req.commande.clone(),
            };
            match state.requests.create(&request, REQUEST_TTL).await {
                Ok(_) => json_response("pending", None, None, decision.exit_code().code()),
                Err(e) => execution_error("approval request", e),
            }
        }
        Decision::Refused(reason) => {
            let raison = match reason {
                Refusal::NotAuthorized => "agent not authorized on (host, family)",
                Refusal::Forbidden => "forbidden pattern or blacklisted family",
            };
            match append_record(
                &state,
                &agent,
                &req,
                &classification,
                CommandStatus::Denied,
                None,
            )
            .await
            {
                Ok(()) => json_response(
                    "refused",
                    None,
                    Some(raison.to_string()),
                    decision.exit_code().code(),
                ),
                Err(e) => execution_error("journal", e),
            }
        }
    }
}

/// Execute the L1 path and journal it. A journal failure is surfaced, never
/// silently dropped — the audit trail is the point of the gateway.
async fn execute_and_journal(
    state: &AppState,
    agent: &str,
    req: &CommandRequest,
    classification: &Classification,
) -> Response {
    let (creds, _ttl) = match state.creds.get_ssh_creds(&req.cible, &req.user).await {
        Ok(ok) => ok,
        Err(e) => return execution_error("creds provider", e),
    };
    let command = Command {
        agent: agent.to_string(),
        target_host: req.cible.clone(),
        user: req.user.clone(),
        raw: req.commande.clone(),
    };
    let output = match state.targets.execute(&command, &creds).await {
        Ok(output) => output,
        Err(e) => return execution_error("target executor", e),
    };
    // shortcut: no sortie size cap, truncate when the real SSH executor lands
    let sortie = [output.stdout.as_str(), output.stderr.as_str()]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    let sortie = redact_secrets(&sortie);
    let exit_code = output.exit_code;

    match append_record(
        state,
        agent,
        req,
        classification,
        CommandStatus::Executed,
        Some(exit_code),
    )
    .await
    {
        Ok(()) => json_response("executed", Some(sortie), None, exit_code),
        // shortcut: command ran but the agent sees "error" if journaling fails —
        // harmless for read-only L1, real once the LogStore is real
        Err(e) => execution_error("journal", e),
    }
}

async fn append_record(
    state: &AppState,
    agent: &str,
    req: &CommandRequest,
    classification: &Classification,
    status: CommandStatus,
    exit_code: Option<i32>,
) -> Result<(), CoreError> {
    state
        .logs
        .append_command(&CommandRecord {
            ts: SystemTime::now(),
            agent: agent.to_string(),
            target_host: req.cible.clone(),
            level: classification.level,
            family: classification.family.clone(),
            command_raw: req.commande.clone(),
            status,
            exit_code,
            decision_id: None,
        })
        .await
}

fn execution_error(stage: &str, e: CoreError) -> Response {
    // shortcut: journal and creds failures also report code 9, until the
    // contract adds an internal error code
    tracing::error!(stage, error = %e, "gateway flow failed");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(CommandResponse {
            statut: "error",
            sortie: None,
            raison: Some("execution failed".to_string()),
            code_retour: ExitCode::SshError.code(),
        }),
    )
        .into_response()
}

/// The router. In-process tests exercise this directly via tower oneshot;
/// TLS is only for the real binary.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/command", post(submit_command))
        .with_state(state)
}
