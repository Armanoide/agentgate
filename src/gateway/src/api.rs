//! Agent-facing API front. One thin handler per request: signature auth →
//! classify → policy → fakes → redact → journal → respond. Classification,
//! policy and redaction stay pure in core; only wiring lives here.

use crate::auth::{
    authenticate, RegisteredKey, AUTH_NAMESPACE, DECISION_NAMESPACE, STATUS_NAMESPACE,
};
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Json, Response},
    routing::post,
    Router,
};
use engine::classification::{classify, Classification};
use engine::config::GatewayConfig;
use engine::decisions::{run_approve, run_deny, ApproveArgs, ApproveError, DenyArgs};
use engine::error::CoreError;
use engine::model::{
    ApprovalRequest, Command, CommandRecord, CommandStatus, DecisionOutcome, DecisionRecord,
    ExitCode, Level, SignatureRequest,
};
use engine::policy::{Decision, PolicyCheck, Refusal};
use engine::ports::{
    ApprovalStore, CredsProvider, GrantStore, LogStore, SignerClient, TargetExecutor,
};
use engine::redact::redact_secrets;
use engine::request::REQUEST_TTL;
use engine::wire::{DecisionKind, DecisionRequest, DecisionResponse};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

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
struct CommandRequest {
    pub commande: String,
    pub cible: String,
    pub user: String,
    /// Unix seconds embedded in the signed body — the freshness proof the
    /// signature alone cannot carry (a captured pair replays otherwise).
    pub ts: Option<u64>,
}

/// Acceptable clock skew / replay window for the signed `ts`.
const AUTH_TIMESTAMP_WINDOW: u64 = 300;

/// Wire code for a backend store failure on `/decision` — the front exits 9 and
/// warns that nothing was reliably placed (a grant may be live); distinct from a
/// policy refusal (6).
const STORE_FAILURE_CODE: i32 = 9;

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
    /// Pending only: the request id the operator approves/denies. Absent on
    /// every other outcome and on legacy requests without an id.
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
}

/// The `/status` envelope — the polling client only needs the statut.
#[derive(Serialize)]
struct StatusResponse {
    statut: &'static str,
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
        id: None,
    })
    .into_response()
}

/// A short unique request id — 4+4 hex, what the operator types back.
fn new_request_id() -> String {
    let mut bytes = [0u8; 4];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut bytes);
    format!(
        "{:02x}{:02x}-{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3]
    )
}

/// Attempts to mint a collision-free id before giving up — 4+4 hex collides
/// only by bad luck, and an id that resolves to another scope must never stand.
const ID_COLLISION_RETRIES: u8 = 5;

/// The signed-body freshness window — one clock check shared by every
/// endpoint, so `/status` and `/decision` behave exactly like `/command`.
fn fresh_enough(signed_ts: u64) -> bool {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    now.abs_diff(signed_ts) <= AUTH_TIMESTAMP_WINDOW
}

/// The signed-body gate both agent endpoints run before touching a store:
/// signature (under the endpoint's own namespace), body, freshness window.
/// An `Err` is the honest response, already built.
// shortcut: axum's Response is 128 bytes by design — box the Err if this gate grows
#[allow(clippy::result_large_err)]
fn authenticate_request(
    state: &AppState,
    headers: &HeaderMap,
    body: &[u8],
    namespace: &str,
) -> Result<(String, CommandRequest), Response> {
    let signature_header = headers
        .get("X-Agent-Signature")
        .and_then(|value| value.to_str().ok());

    let agent = match authenticate(&state.keys, body, signature_header, namespace) {
        Ok(agent) => agent,
        Err(reason) => {
            // No truthful identity — the request is not journaled.
            tracing::warn!(reason, "signature auth refused");
            return Err(json_response(
                "refused",
                None,
                Some(reason),
                ExitCode::Refused.code(),
            ));
        }
    };

    let req: CommandRequest = match serde_json::from_slice(body) {
        Ok(req) => req,
        Err(_) => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(CommandResponse {
                    statut: "error",
                    sortie: None,
                    raison: Some("malformed request body".into()),
                    code_retour: ExitCode::Refused.code(),
                    id: None,
                }),
            )
                .into_response());
        }
    };

    let Some(signed_ts) = req.ts else {
        return Err(json_response(
            "refused",
            None,
            Some("missing timestamp".into()),
            ExitCode::Refused.code(),
        ));
    };
    if !fresh_enough(signed_ts) {
        return Err(json_response(
            "refused",
            None,
            Some("stale timestamp".into()),
            ExitCode::Refused.code(),
        ));
    }
    Ok((agent, req))
}

/// The `/decision` gate: signature under DECISION_NAMESPACE (a `/command`
/// capture must not replay here) + body + the same freshness window.
#[allow(clippy::result_large_err)]
fn authenticate_decision_request(
    state: &AppState,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(String, DecisionRequest), Response> {
    let signature_header = headers
        .get("X-Agent-Signature")
        .and_then(|value| value.to_str().ok());

    let agent = match authenticate(&state.keys, body, signature_header, DECISION_NAMESPACE) {
        Ok(agent) => agent,
        Err(reason) => {
            tracing::warn!(reason, "decision signature auth refused");
            return Err(decision_response(
                "refused",
                Some(reason),
                ExitCode::Refused.code(),
            ));
        }
    };

    let req: DecisionRequest = match serde_json::from_slice(body) {
        Ok(req) => req,
        Err(_) => {
            return Err(decision_response(
                "refused",
                Some("malformed request body".into()),
                ExitCode::Refused.code(),
            ));
        }
    };

    if !fresh_enough(req.ts) {
        return Err(decision_response(
            "refused",
            Some("stale timestamp".into()),
            ExitCode::Refused.code(),
        ));
    }
    Ok((agent, req))
}

/// The `/decision` envelope — `statut` is granted/denied/expired/refused.
fn decision_response(statut: &str, raison: Option<String>, code_retour: i32) -> Response {
    Json(DecisionResponse {
        statut: statut.to_string(),
        raison,
        code_retour,
    })
    .into_response()
}

/// `POST /decision` — the operator's round-2 answer, central: the gateway
/// resolves the id to its scope, guards the pin and runs the engine's
/// approve/deny flow. Clients never touch the stores.
async fn decide_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (_agent, req) = match authenticate_decision_request(&state, &headers, &body) {
        Ok(authenticated) => authenticated,
        Err(response) => return response,
    };

    // The operator identity is mandatory before any store touch — a decision
    // with no name to journal is not a decision.
    if req.decided_by.trim().is_empty() {
        return decision_response(
            "refused",
            Some("missing operator identity".into()),
            ExitCode::Refused.code(),
        );
    }

    // Resolve the id to its scope — an unknown or dead id resolves to nothing.
    let (agent, family, host) = match state.requests.mapping_get(&req.id).await {
        Ok(Some(scope)) => scope,
        Ok(None) => {
            return decision_response(
                "refused",
                Some("unknown request id — no open request".into()),
                ExitCode::Refused.code(),
            )
        }
        Err(e) => return decision_response("refused", Some(e.to_string()), STORE_FAILURE_CODE),
    };

    // Re-read the open request — its id must still be the one answered, so a
    // lingering mapping to a re-opened scope cannot decide the new request;
    // expiry and the host pin are judged by the guard inside run_approve/deny.
    match state.requests.get(&agent, &family, &host).await {
        Ok(Some((request, _))) => {
            if request.id.as_deref() != Some(req.id.as_str()) {
                return decision_response(
                    "refused",
                    Some("request id no longer open — resubmit".into()),
                    ExitCode::Refused.code(),
                );
            }
        }
        Ok(None) => {
            return decision_response(
                "refused",
                Some("no open request".into()),
                ExitCode::Refused.code(),
            )
        }
        Err(e) => return decision_response("refused", Some(e.to_string()), STORE_FAILURE_CODE),
    }

    let current_pin = pinned_host_key(&state.config.hosts, &host).unwrap_or("");
    if current_pin.is_empty() {
        return decision_response(
            "refused",
            Some(format!("host {host} not pinned in config — refusing")),
            ExitCode::Refused.code(),
        );
    }

    match req.decision {
        DecisionKind::Approve => {
            let args = ApproveArgs {
                agent,
                family,
                host,
            };
            match run_approve(
                &*state.requests,
                &*state.grants,
                &*state.logs,
                &args,
                current_pin,
                &req.decided_by,
            )
            .await
            {
                Ok(()) => decision_response("granted", None, 0),
                Err(error) => decision_failure(error),
            }
        }
        DecisionKind::Deny => {
            // fail-closed: a denial without a real motif is not a decision — the
            // gate holds whether the reason is absent or blank, same message either way
            let reason = match req.reason.as_deref() {
                Some(r) if !r.trim().is_empty() => r.to_string(),
                _ => {
                    return decision_response(
                        "refused",
                        Some("deny requires a reason".into()),
                        ExitCode::Refused.code(),
                    )
                }
            };
            let args = DenyArgs {
                agent,
                family,
                host,
                reason,
            };
            match run_deny(
                &*state.requests,
                &*state.logs,
                &args,
                current_pin,
                &req.decided_by,
            )
            .await
            {
                // the envelope carries the motif, not run_deny's echo line
                Ok(()) => decision_response("denied", req.reason, 0),
                Err(error) => decision_failure(error),
            }
        }
    }
}

/// Honest mapping of the engine's error to a statut — classified by variant,
/// never by message text: stale → "expired", refusal → "refused", a backend
/// store failure → "refused" + code 9 (nothing was reliably placed).
fn decision_failure(error: ApproveError) -> Response {
    match &error {
        ApproveError::Expired(_) => {
            decision_response("expired", Some(error.message()), ExitCode::Refused.code())
        }
        ApproveError::Refused(_) => {
            decision_response("refused", Some(error.message()), ExitCode::Refused.code())
        }
        ApproveError::Store(_) => {
            decision_response("refused", Some(error.message()), STORE_FAILURE_CODE)
        }
    }
}

async fn submit_command(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (agent, req) = match authenticate_request(&state, &headers, &body, AUTH_NAMESPACE) {
        Ok(authenticated) => authenticated,
        Err(response) => return response,
    };

    let classification = classify(&req.commande);
    // L1 never needs a grant. L2/L3 read the store: a Redis failure is
    // fail-closed — the command must not degrade to "no grant" silently.
    let grant_ttl = if classification.level == Level::L1 {
        None
    } else {
        match state
            .grants
            .check(&agent, &classification.family, &req.cible)
            .await
        {
            Ok(Some(ttl)) => Some(ttl),
            Ok(None) => None,
            Err(e) => {
                if let Err(journal_err) = append_record(
                    &state,
                    &agent,
                    &req,
                    &classification,
                    CommandStatus::Denied,
                    None,
                )
                .await
                {
                    tracing::warn!(stage = "journal", error = %journal_err, "audit row for grant-check failure failed");
                }
                return execution_error("grant check", e);
            }
        }
    };
    let has_grant = grant_ttl.is_some();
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
                execute_and_journal(&state, &agent, &req, &classification, None).await
            } else {
                execute_granted(&state, &agent, &req, &classification, grant_ttl).await
            }
        }
        Decision::ApprovalRequired => {
            let pinned = pinned_host_key(&state.config.hosts, &req.cible).unwrap_or("");
            // Stale / host-key-changed guard: the old request is journaled as
            // its honest outcome and closed before the fresh pending flow.
            // Journaling lives in engine::guard — this branch owns the delete
            // policy and the honest error if it cannot close the stale ask.
            let mut stale_delete_failed = false;
            match state
                .requests
                .get(&agent, &classification.family, &req.cible)
                .await
            {
                Ok(Some((old, expired))) => {
                    match engine::guard::journal_stale(state.logs.as_ref(), &old, expired, pinned)
                        .await
                    {
                        Ok(Some(_action)) => {
                            if let Err(e) = state
                                .requests
                                .delete(&old.agent, &old.family, &old.target_host)
                                .await
                            {
                                // not closed → no fresh pending flow: the client
                                // would wait for an approval that cannot exist; the
                                // request is still open, so its id must stay resolvable
                                tracing::warn!(stage = "approval request", error = %e, "stale request delete failed");
                                stale_delete_failed = true;
                            } else if let Some(id) = &old.id {
                                // the id dies only once the request is really closed —
                                // clear the mapping so dead ids do not linger on the scope
                                if let Err(e) = state.requests.mapping_delete(id).await {
                                    tracing::warn!(stage = "request mapping", error = %e, "stale request mapping delete failed");
                                }
                            }
                        }
                        Ok(None) => {}
                        Err(e) => return execution_error("journal", e),
                    }
                }
                Ok(None) => {}
                Err(e) => return execution_error("approval request", e),
            }
            if stale_delete_failed {
                return json_response(
                    "error",
                    None,
                    Some("approval request failed to close stale request".to_string()),
                    ExitCode::SshError.code(),
                );
            }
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
            // A short id for the operator. Request first (NX dedups the scope),
            // then its mapping. If the id collides with another live request's
            // mapping, close the just-created request and retry with a fresh id —
            // an id that resolves to another scope must never stand.
            let mut pending_id: Option<String> = None;
            for _ in 0..ID_COLLISION_RETRIES {
                let id = new_request_id();
                let request = ApprovalRequest {
                    id: Some(id.clone()),
                    agent: agent.to_string(),
                    target_host: req.cible.clone(),
                    family: classification.family.clone(),
                    level: classification.level,
                    command_raw: req.commande.clone(),
                    host_key: pinned.to_string(),
                };
                match state.requests.create(&request, REQUEST_TTL).await {
                    Ok(true) => {
                        match state
                            .requests
                            .mapping_create(&id, &agent, &classification.family, &req.cible)
                            .await
                        {
                            Ok(true) => {
                                pending_id = Some(id);
                                break;
                            }
                            Ok(false) => {
                                tracing::warn!("request id collision — regenerating");
                                if let Err(e) = state
                                    .requests
                                    .delete(&agent, &classification.family, &req.cible)
                                    .await
                                {
                                    return execution_error("approval request", e);
                                }
                            }
                            Err(e) => return execution_error("approval request", e),
                        }
                    }
                    Ok(false) => {
                        // dedup: the open request's id is the answer — no second
                        // request, no new mapping, no overwrite. A store failure
                        // is an error, never a pending answer stripped of its id.
                        match state
                            .requests
                            .get(&agent, &classification.family, &req.cible)
                            .await
                        {
                            Ok(Some((open, _))) => pending_id = open.id,
                            Ok(None) => {}
                            Err(e) => return execution_error("approval request", e),
                        }
                        break;
                    }
                    Err(e) => return execution_error("approval request", e),
                }
            }
            let Some(pending_id) = pending_id else {
                // every id collided and each fresh request was closed again —
                // nothing is open, so answering "pending" would be a lie
                return execution_error(
                    "approval request",
                    CoreError::RequestStore(format!(
                        "no unique request id after {ID_COLLISION_RETRIES} attempts"
                    )),
                );
            };
            Json(CommandResponse {
                statut: "pending",
                sortie: None,
                raison: None,
                code_retour: decision.exit_code().code(),
                id: Some(pending_id),
            })
            .into_response()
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

/// `POST /status` — the client's approval poll. Same signed body shape as
/// `/command` but its own namespace (no cross-endpoint replay), read-only:
/// granted (grant present) > pending (open request) > expired (open but
/// lapsed) > declined (nothing open). Nothing is journaled.
async fn get_status(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let (agent, req) = match authenticate_request(&state, &headers, &body, STATUS_NAMESPACE) {
        Ok(authenticated) => authenticated,
        Err(response) => return response,
    };

    let classification = classify(&req.commande);
    // fail-closed like /command — a store failure is an error, never "declined"
    match state
        .grants
        .check(&agent, &classification.family, &req.cible)
        .await
    {
        Ok(Some(_ttl)) => return Json(StatusResponse { statut: "granted" }).into_response(),
        Ok(None) => {}
        Err(e) => return execution_error("grant check", e),
    }
    match state
        .requests
        .get(&agent, &classification.family, &req.cible)
        .await
    {
        Ok(Some((_, false))) => Json(StatusResponse { statut: "pending" }).into_response(),
        Ok(Some((_, true))) => Json(StatusResponse { statut: "expired" }).into_response(),
        Ok(None) => Json(StatusResponse { statut: "declined" }).into_response(),
        Err(e) => execution_error("approval request", e),
    }
}

/// The signature is proof of the grant, never a wire payload — the target
/// does not see it; the enforcement point is the signer itself.
async fn execute_granted(
    state: &AppState,
    agent: &str,
    req: &CommandRequest,
    classification: &Classification,
    grant_ttl: Option<std::time::Duration>,
) -> Response {
    let host_key = match pinned_host_key(&state.config.hosts, &req.cible) {
        Some(key) => key.to_string(),
        None => {
            if let Err(journal_err) = append_record(
                state,
                agent,
                req,
                classification,
                CommandStatus::Denied,
                None,
            )
            .await
            {
                tracing::warn!(stage = "journal", error = %journal_err, "audit row for missing host pin failed");
            }
            return execution_error(
                "signer",
                CoreError::Config("no pinned host key for target".into()),
            );
        }
    };
    let signature = match state
        .signer
        .sign(&SignatureRequest {
            agent: agent.to_string(),
            family: classification.family.clone(),
            target_host: req.cible.clone(),
            host_key,
            command_raw: req.commande.clone(),
        })
        .await
    {
        Ok(signature) => signature,
        Err(_) => {
            // The signer is the enforcement point: a refusal is a hard
            // refusal. The attempt is audited like any other denial — a
            // journal failure here must not hide the refusal.
            if let Err(journal_err) = append_record(
                state,
                agent,
                req,
                classification,
                CommandStatus::Denied,
                None,
            )
            .await
            {
                tracing::error!(stage = "journal", error = %journal_err, "audit row for signer denial failed");
            }
            let raison = "execution failed".to_string();
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(CommandResponse {
                    statut: "error",
                    sortie: None,
                    raison: Some(raison),
                    code_retour: ExitCode::SshError.code(),
                    id: None,
                }),
            )
                .into_response();
        }
    };
    let _ = signature;
    execute_and_journal(
        state,
        agent,
        req,
        classification,
        Some(DecisionRecord {
            ts: SystemTime::now(),
            agent: agent.to_string(),
            target_host: req.cible.clone(),
            family: classification.family.clone(),
            level: classification.level,
            outcome: DecisionOutcome::AutoGrant,
            decided_by: "auto_grant".to_string(),
            reason: None,
            grant_ttl,
        }),
    )
    .await
}

/// The pinned host key for `target_host` ("host" or "host:port"). None when
/// the host is absent from config — the caller refuses, since the signer
/// binds its signature to the pinned key.
fn pinned_host_key<'a>(
    hosts: &'a [engine::config::HostConfig],
    target_host: &str,
) -> Option<&'a str> {
    hosts
        .iter()
        .find(|h| h.host == target_host)
        .map(|h| h.host_key.as_str())
}

/// Execute the L1 path and journal it. A journal failure is surfaced, never
/// silently dropped — the audit trail is the point of the gateway.
/// `decision` is the journaled decision row (L2/L3 auto-grant only).
async fn execute_and_journal(
    state: &AppState,
    agent: &str,
    req: &CommandRequest,
    classification: &Classification,
    decision: Option<DecisionRecord>,
) -> Response {
    let (creds, _ttl) = match state.creds.get_ssh_creds(&req.cible, &req.user).await {
        Ok(ok) => ok,
        Err(e) => {
            // failed before execution — the attempt is audited
            if let Err(journal_err) = append_record(
                state,
                agent,
                req,
                classification,
                CommandStatus::Denied,
                None,
            )
            .await
            {
                tracing::warn!(stage = "journal", error = %journal_err, "audit row for creds failure failed");
            }
            return execution_error("creds provider", e);
        }
    };
    let command = Command {
        agent: agent.to_string(),
        target_host: req.cible.clone(),
        user: req.user.clone(),
        raw: req.commande.clone(),
    };
    let output = match state.targets.execute(&command, &creds).await {
        Ok(output) => output,
        Err(e) => {
            if let Err(journal_err) = append_record(
                state,
                agent,
                req,
                classification,
                CommandStatus::Denied,
                None,
            )
            .await
            {
                tracing::warn!(stage = "journal", error = %journal_err, "audit row for executor failure failed");
            }
            return execution_error("target executor", e);
        }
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
        Ok(()) => {
            if let Some(record) = decision {
                if let Err(e) = state.logs.append_decision(&record).await {
                    return execution_error("journal", e);
                }
            }
            json_response("executed", Some(sortie), None, exit_code)
        }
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
            id: None,
        }),
    )
        .into_response()
}

/// The router. In-process tests exercise this directly via tower oneshot;
/// TLS is only for the real binary.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/command", post(submit_command))
        .route("/status", post(get_status))
        .route("/decision", post(decide_request))
        .with_state(state)
}
