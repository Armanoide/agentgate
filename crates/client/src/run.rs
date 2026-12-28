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
    CommandResponse, DecisionRequest, DecisionResponse, PolicyResponse, SignedBody, AUTH_NAMESPACE,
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

/// GET `/api/policy` with the operator token — the host's allowed operations.
pub async fn get_policy(
    client: &reqwest::Client,
    gateway: &str,
    host: &str,
    operator_token: &str,
) -> Result<PolicyResponse, ClientError> {
    let resp = client
        .get(format!("{gateway}/api/policy"))
        .query(&[("host", host)])
        .header("X-Operator-Token", operator_token)
        .send()
        .await
        .map_err(|e| ClientError::Connexion(format!("policy request failed: {e}")))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| ClientError::Connexion(format!("cannot read policy response: {e}")))?;
    if !status.is_success() {
        return Err(ClientError::Connexion(format!(
            "gateway refused policy request ({status}): {}",
            text.trim()
        )));
    }
    serde_json::from_str(&text)
        .map_err(|e| ClientError::Connexion(format!("unparseable policy response ({status}): {e}")))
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
mod tests;
