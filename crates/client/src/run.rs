//! Submit one command through the gateway — thin glue over the wire contract.

use serde::Deserialize;
use ssh_key::{Algorithm, PrivateKey};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::ClientError;
use crate::signing::signature_header;
use engine::wire::SignedBody;

/// Everything the client needs for one submission.
pub struct RunArgs {
    /// Gateway URL as passed (e.g. `https://machineB.local:8443`) — used as-is, no trailing slash added.
    pub gateway: String,
    /// Path to the OpenSSH Ed25519 private key.
    pub agent_key: String,
    /// Path to a CA/self-signed gateway cert (PEM) to trust; `None` uses system roots.
    pub gateway_ca: Option<String>,
    pub commande: String,
    pub cible: String,
    /// Target unix user (the CLI defaults it to `agent`).
    pub user: String,
}

/// The gateway's response envelope; the client ignores `statut` — stdout/stderr and
/// the exit code come from `sortie`/`raison`/`code_retour`.
#[derive(Deserialize)]
struct CommandResponse {
    sortie: Option<String>,
    raison: Option<String>,
    code_retour: i32,
}

/// One reqwest::Client build path — system roots by default, or only the
/// pinned CA when the caller passes one (system roots disabled, not weakened).
fn build_client(gateway_ca: Option<&str>) -> Result<reqwest::Client, ClientError> {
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

/// Submit one command through the gateway. Returns the gateway's semantic exit
/// code (0 executed, 6 refused, 7 pending, 9 error).
pub async fn run(args: &RunArgs) -> Result<u8, ClientError> {
    if args.gateway.trim().is_empty() {
        return Err(ClientError::Usage("gateway URL is empty".into()));
    }
    if args.agent_key.trim().is_empty() {
        return Err(ClientError::Usage("agent key path is empty".into()));
    }

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| ClientError::Connexion(format!("cannot read system clock: {e}")))?
        .as_secs();

    let body = serde_json::to_vec(&SignedBody {
        commande: args.commande.clone(),
        cible: args.cible.clone(),
        user: args.user.clone(),
        ts,
    })
    .map_err(|e| ClientError::Connexion(format!("cannot encode request body: {e}")))?;

    let pem = std::fs::read_to_string(&args.agent_key).map_err(|e| {
        ClientError::Usage(format!("cannot load agent key {}: {e}", args.agent_key))
    })?;
    // mirror the signer's loose-key refusal — a reachable key is a reachable agent
    let metadata = std::fs::metadata(&args.agent_key).map_err(|e| {
        ClientError::Usage(format!("cannot load agent key {}: {e}", args.agent_key))
    })?;
    use std::os::unix::fs::PermissionsExt;
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(ClientError::Usage(format!(
            "agent key {} must be owner-only (chmod 600)",
            args.agent_key
        )));
    }
    let key = PrivateKey::from_openssh(&pem).map_err(|e| {
        ClientError::Usage(format!("cannot load agent key {}: {e}", args.agent_key))
    })?;
    if key.algorithm() != Algorithm::Ed25519 {
        return Err(ClientError::Usage("agent key must be Ed25519".into()));
    }

    let header = signature_header(&key, &body)?;

    let url = format!("{}/command", args.gateway);
    let client = build_client(args.gateway_ca.as_deref())?;
    let resp = client
        .post(&url)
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

    let parsed: CommandResponse = serde_json::from_str(&text).map_err(|e| {
        ClientError::Connexion(format!("unparseable gateway response ({status}): {e}"))
    })?;

    if let Some(sortie) = &parsed.sortie {
        println!("{sortie}");
    }
    if let Some(raison) = &parsed.raison {
        eprintln!("{raison}");
    }
    Ok(parsed.code_retour as u8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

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
            commande: "id".into(),
            cible: "machineA".into(),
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
}
