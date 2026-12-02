//! State, wire envelopes and the helpers every resource shares.

pub(crate) mod auth;

use crate::auth::RegisteredKey;
use axum::{
    http::StatusCode,
    response::{IntoResponse, Json, Response},
};
use engine::classification::Classification;
use engine::config::GatewayConfig;
use engine::error::CoreError;
use engine::model::{CommandRecord, CommandStatus, ExitCode};
use engine::ports::{
    ApprovalStore, CredsProvider, GrantStore, LogStore, SignerClient, TargetExecutor,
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
    pub signer: Arc<dyn SignerClient>,
}

/// Wire format — French field names as the contract documents.
#[derive(Debug, Deserialize)]
pub(crate) struct CommandRequest {
    pub command: String,
    pub host: String,
    pub user: String,
    /// Unix seconds embedded in the signed body — the freshness proof the
    /// signature alone cannot carry (a captured pair replays otherwise).
    pub ts: Option<u64>,
}

/// Response envelope: `statut` is the gateway outcome (executed/refused/pending/
/// error); `code_retour` is the command outcome — target exit code when executed,
/// semantic 6/7/9 on gateway-level outcomes. A target exiting 6/7/9 is told apart
/// by `statut`.
#[derive(Debug, Serialize)]
pub(crate) struct CommandResponse {
    pub(crate) statut: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) sortie: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) raison: Option<String>,
    pub(crate) code_retour: i32,
    /// Pending only: the request id the operator approves/denies. Absent on
    /// every other outcome and on legacy requests without an id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) id: Option<String>,
}

pub(crate) fn json_response(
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
        id: None,
    })
    .into_response()
}

/// The pinned host key for `target_host` ("host" or "host:port"). None when
/// the host is absent from config — the caller refuses, since the signer
/// binds its signature to the pinned key.
pub(crate) fn pinned_host_key<'a>(
    hosts: &'a [engine::config::HostConfig],
    target_host: &str,
) -> Option<&'a str> {
    hosts
        .iter()
        .find(|h| h.host == target_host)
        .map(|h| h.host_key.as_str())
}

pub(crate) async fn append_record(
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
            target_host: req.host.clone(),
            level: classification.level,
            family: classification.family.clone(),
            command_raw: req.command.clone(),
            status,
            exit_code,
            decision_id: None,
        })
        .await
}

pub(crate) fn execution_error(stage: &str, e: CoreError) -> Response {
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
            id: None,
        }),
    )
        .into_response()
}
