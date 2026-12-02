//! Prod-like composition test against throwaway sandboxes on the dind test
//! daemon: one in-process gateway stack (real router + real adapters — the
//! router, OpenBao creds flow, SSH target, signer over a Unix socket, Redis
//! grant/approval stores, Postgres log store) driven by signed requests from
//! a freshly generated keypair. The sshd trusts exactly the OpenBao SSH CA
//! extracted from the real vault — the same shape prod uses: the vault signs
//! a short-lived cert for user `agent`, and the sshd trusts the vault's CA
//! as TrustedUserCAKeys.
//!
//! Gated: only runs with AGENTGATE_PROD_LIKE_INTEGRATION=1. Plain `cargo test`
//! prints SKIP and returns — this file is NOT a silent pass. It has never been
//! run live in the repo's CI; treat it as an honest dry-run gate, not a proof
//! of a full end-to-end run.
//!
//! Not covered here (honesty):
//! - Full hash-chain re-verification is covered by logs_postgres_integration.rs;
//!   this file only proves linkage shape (prev_hash links, genesis, non-empty
//!   hashes), not a full re-verify.
//! - AC2's executed row carries decision_id=NULL by design (api.rs hardcodes
//!   it) — both rows + an auto_grant decision row are asserted. Do NOT fabricate
//!   the linkage.
//! - The L3 command `docker restart nginx` runs against an alpine sshd with no
//!   docker: sortie is the real (non-empty) output, not exit 0.
//! - The signer is wired for both tests; only AC2 calls it (L1 never touches
//!   the signer by design — the whole point of AC1).

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use db::{build_approval_store, build_grant_store, build_log_store};
use engine::config::GatewayConfig;
use engine::hash_chain::GENESIS_HASH;
use engine::model::{Grant, Level};
use gateway::api::AppState;
use gateway::auth::{parse_registered_keys, AUTH_NAMESPACE};
use gateway::http_server::router;
use rand_core::OsRng;
use ssh_key::{Algorithm, HashAlg, PrivateKey};
use std::path::{Path, PathBuf};
use std::process::Command as Shell;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio_postgres::NoTls;
use tower::ServiceExt;

struct KeyPair {
    key: PrivateKey,
    public: String,
}

fn keypair() -> KeyPair {
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).expect("keygen");
    let public = key.public_key().to_openssh().expect("openssh");
    KeyPair { key, public }
}

fn sign(key: &PrivateKey, body: &[u8]) -> String {
    let sig = key
        .sign(AUTH_NAMESPACE, HashAlg::Sha256, body)
        .expect("sign");
    BASE64.encode(sig.to_pem(ssh_key::LineEnding::LF).expect("pem"))
}

fn request_body(command: &str, host: &str, ts: u64) -> String {
    format!("{{\"command\":\"{command}\",\"host\":\"{host}\",\"user\":\"agent\",\"ts\":{ts}}}")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// The two tests boot their own stacks; serialize so both stay within the
/// single port ranges (ssh 18500-18504, pg 18400-18404, redis 18300-18304,
/// openbao 18200-18204).
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn test_path(script: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/{script}"))
}

fn sandbox_dir(prefix: &str) -> PathBuf {
    let target = std::env::var("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"));
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    target.join(format!("{prefix}-sandbox-{}-{nanos}", std::process::id()))
}

fn report<'a>(report: &'a [(String, String)], key: &str) -> &'a str {
    report
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .unwrap_or_else(|| panic!("sandbox report missing {key}: {report:?}"))
}

/// Runs a sandbox script's `up`, parses its KEY=VALUE report.
fn sandbox_up(script: &str, dir: &Path, pubkey: Option<&str>) -> Vec<(String, String)> {
    let mut cmd = Shell::new("bash");
    cmd.arg(test_path(script))
        .args(["up", &dir.to_string_lossy()]);
    if let Some(key) = pubkey {
        cmd.arg(key);
    }
    let out = cmd.output().expect("sandbox script must be runnable");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        out.status.success(),
        "{script} up failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    stdout
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// Cleans its sandbox on drop, even when a later boot fails.
struct SandboxGuard {
    script: &'static str,
    dir: PathBuf,
    name: String,
}

impl Drop for SandboxGuard {
    fn drop(&mut self) {
        let status = Shell::new("bash")
            .arg(test_path(self.script))
            .args(["down", &self.dir.to_string_lossy(), &self.name])
            .status();
        match status {
            Ok(s) if s.success() => println!("sandbox {} cleaned up", self.name),
            other => eprintln!("CLEANUP FAILED for {}: {other:?}", self.name),
        }
    }
}

struct Stack {
    bao_dir: PathBuf,
    target: String,
    host_key: String,
    bao_addr: String,
    pg_addr: String,
    redis_addr: String,
}

/// Boots the four sandboxes and the signer. Cleanup rides the Drop guards
/// held by the caller — booting is ordered so a failure leaves nothing behind.
async fn boot(guards: &mut Vec<SandboxGuard>) -> (Stack, SignerGuard) {
    let bao_dir = sandbox_dir("prod-like-bao");
    let bao_report = sandbox_up("openbao_sandbox.sh", &bao_dir, None);
    let bao_name = report(&bao_report, "NAME").to_string();
    guards.push(SandboxGuard {
        script: "openbao_sandbox.sh",
        dir: bao_dir.clone(),
        name: bao_name,
    });
    let bao_port: u16 = report(&bao_report, "PORT").parse().expect("numeric port");
    let root = report(&bao_report, "ROOT").to_string();
    let bao_addr = format!("https://dind:{bao_port}");

    // Pull the vault's SSH CA with the root token — the only identity allowed
    // to read it — and hand it to the sshd. This is the one thing the whole
    // composition stands on: without it the gateway's OpenBao creds cannot
    // authenticate against the target.
    let ca_key = fetch_ca_public_key(&bao_dir, &bao_addr, &root).await;

    let ssh_dir = sandbox_dir("prod-like-ssh");
    let ssh_report = sandbox_up("ssh_sandbox.sh", &ssh_dir, Some(&ca_key));
    guards.push(SandboxGuard {
        script: "ssh_sandbox.sh",
        dir: ssh_dir.clone(),
        name: report(&ssh_report, "NAME").to_string(),
    });
    let ssh_port: u16 = report(&ssh_report, "PORT").parse().expect("numeric port");
    let target = format!("dind:{ssh_port}");
    let host_key = report(&ssh_report, "HOSTKEY").to_string();
    let redis_dir = sandbox_dir("prod-like-redis");
    let redis_report = sandbox_up("redis_sandbox.sh", &redis_dir, None);
    guards.push(SandboxGuard {
        script: "redis_sandbox.sh",
        dir: redis_dir.clone(),
        name: report(&redis_report, "NAME").to_string(),
    });
    let redis_port: u16 = report(&redis_report, "PORT").parse().expect("numeric port");
    let redis_addr = format!("dind:{redis_port}");

    let pg_dir = sandbox_dir("prod-like-pg");
    let pg_report = sandbox_up("postgres_sandbox.sh", &pg_dir, None);
    guards.push(SandboxGuard {
        script: "postgres_sandbox.sh",
        dir: pg_dir.clone(),
        name: report(&pg_report, "NAME").to_string(),
    });
    let pg_port: u16 = report(&pg_report, "PORT").parse().expect("numeric port");
    let pg_addr = format!("dind:{pg_port}");
    // The signer is the enforcement point: its key lives in the bao sandbox
    // dir (throwaway), owner-only, and never reaches the gateway config.
    let key_path = bao_dir.join("signer_ed25519");
    let signer_key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).expect("keygen");
    std::fs::write(
        &key_path,
        signer_key.to_openssh(ssh_key::LineEnding::LF).expect("pem"),
    )
    .expect("write signer key");
    std::fs::set_permissions(
        &key_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .expect("chmod 0600");

    // Unix socket paths are capped at SUN_LEN — the socket lives beside
    // the sandbox in a short temp path instead of the long target dir.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let socket = std::env::temp_dir().join(format!(
        "agentgate-prod-like-{}-{nanos}.sock",
        std::process::id()
    ));
    let signer_toml = format!(
        "socket_path = \"{}\"\nredis_addr = \"{}\"\nkey_path = \"{}\"\n",
        socket.display(),
        redis_addr,
        key_path.display()
    );
    let signer_config =
        signer::SignerConfig::from_toml(&signer_toml).expect("signer config must parse");
    let server = tokio::spawn(signer::run(signer_config));

    (
        Stack {
            bao_dir,
            target,
            host_key,
            bao_addr,
            pg_addr,
            redis_addr,
        },
        SignerGuard { server, socket },
    )
}

async fn fetch_ca_public_key(dir: &Path, addr: &str, root: &str) -> String {
    let cert = std::fs::read(dir.join("client.crt")).expect("client cert");
    let key = std::fs::read(dir.join("client.key")).expect("client key");
    let ca = std::fs::read(dir.join("ca.crt")).expect("ca cert");
    let client = reqwest::Client::builder()
        .identity(
            reqwest::Identity::from_pem(&[cert, b"\n".to_vec(), key].concat()).expect("identity"),
        )
        .add_root_certificate(reqwest::Certificate::from_pem(&ca).expect("root cert"))
        .tls_built_in_root_certs(false)
        .build()
        .expect("client builds");
    let resp = client
        .get(format!("{addr}/v1/ssh/config/ca"))
        .header("X-Vault-Token", root)
        .send()
        .await
        .unwrap_or_else(|e| panic!("ca fetch: {e}"));
    assert!(resp.status().is_success(), "ca fetch: {}", resp.status());
    let body: serde_json::Value = resp.json().await.expect("ca json");
    let key_line = body["data"]["public_key"]
        .as_str()
        .expect("public_key present")
        .trim()
        .to_string();
    assert!(
        key_line.starts_with("ssh-ed25519 "),
        "expected an ed25519 CA public key: {key_line}"
    );
    key_line
}

/// Waits for the socket to appear so the first client round trip never fails
/// on a not-yet-bound listener. Bounded — a dead signer fails the test.
async fn wait_for_socket(socket: &Path) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !socket.exists() {
        if std::time::Instant::now() > deadline {
            panic!("signer socket never appeared: {}", socket.display());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn config_for(
    bao_addr: &str,
    pg_addr: &str,
    redis_addr: &str,
    signer_socket: &Path,
    stack: &Stack,
    public_key: &str,
    allowed_families: &[&str],
) -> GatewayConfig {
    let target = &stack.target;
    let bao_dir = &stack.bao_dir;
    let families = allowed_families
        .iter()
        .map(|f| format!("\"{f}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let toml = format!(
        r#"listen = "127.0.0.1:8443"
bao_addr = "{bao_addr}"
postgres_addr = "{pg_addr}"
redis_addr = "{redis_addr}"
signer_socket = "{socket}"
ssh_cert_ttl_secs = 600
bao_ssh_sign_role = "ssh-client-sign"
bao_client_cert = "{cert}"
bao_client_key = "{key}"
bao_ca_cert = "{ca}"

[[agents]]
name = "agent1"
public_key = "{public_key}"
allowed_hosts = ["{target}"]
allowed_families = [{families}]

[[hosts]]
host = "{target}"
host_key = "{host_key}"
"#,
        socket = signer_socket.display(),
        cert = bao_dir.join("client.crt").display(),
        key = bao_dir.join("client.key").display(),
        ca = bao_dir.join("ca.crt").display(),
        target = target,
        host_key = stack.host_key.as_str(),
        public_key = public_key,
    );
    GatewayConfig::from_toml(&toml).expect("sandbox config must parse")
}

fn real_state(config: GatewayConfig) -> AppState {
    let keys = parse_registered_keys(&config).expect("keys parse");
    let creds = gateway::build_creds_provider(&config).expect("creds builds");
    let targets = gateway::build_target_executor(&config).expect("targets builds");
    let signer_client = gateway::build_signer_client(&config).expect("signer client builds");
    let logs = build_log_store(&config).expect("logs builds");
    let grants = build_grant_store(&config).expect("grants build");
    let requests = build_approval_store(&config).expect("requests builds");
    AppState {
        config,
        keys,
        creds: Arc::from(creds),
        targets: Arc::from(targets),
        logs: Arc::from(logs),
        grants: Arc::from(grants),
        requests: Arc::from(requests),
        signer: Arc::from(signer_client),
    }
}

async fn post_command(
    state: &AppState,
    body: &str,
    signature: &str,
) -> (StatusCode, serde_json::Value) {
    let request = Request::builder()
        .method("POST")
        .uri("/api/command")
        .header("content-type", "application/json")
        .header("X-Agent-Signature", signature)
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = router(state.clone()).oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    (status, json)
}

async fn raw_query(pg_addr: &str, sql: &str) -> Vec<tokio_postgres::Row> {
    let (raw, conn) =
        tokio_postgres::connect(&format!("postgres://agentgate@{pg_addr}/agentgate"), NoTls)
            .await
            .expect("raw connection");
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            eprintln!("raw connection closed: {e}");
        }
    });
    raw.query(sql, &[]).await.expect("raw query")
}

struct SignerGuard {
    server: tokio::task::JoinHandle<Result<(), engine::error::CoreError>>,
    socket: PathBuf,
}

impl Drop for SignerGuard {
    fn drop(&mut self) {
        self.server.abort();
        let _ = std::fs::remove_file(&self.socket);
    }
}

#[tokio::test]
async fn l1_passthrough_through_the_real_router() {
    if std::env::var("AGENTGATE_PROD_LIKE_INTEGRATION").as_deref() != Ok("1") {
        println!("SKIP: set AGENTGATE_PROD_LIKE_INTEGRATION=1 to run against the real sandboxes");
        return;
    }
    let _serial = SERIAL.lock().await;
    let mut guards: Vec<SandboxGuard> = Vec::new();
    let (stack, signer) = boot(&mut guards).await;
    // the signer is wired but never called on the L1 path — proving its bind
    // means the stack is the one the gateway boots, not a test-local fake
    wait_for_socket(&signer.socket).await;

    let target = stack.target.clone();
    let pair = keypair();
    let config = config_for(
        &stack.bao_addr,
        &stack.pg_addr,
        &stack.redis_addr,
        &signer.socket,
        &stack,
        &pair.public,
        &["df"],
    );
    let state = real_state(config);

    let body = request_body("df", &target, now_secs());
    let signature = sign(&pair.key, body.as_bytes());
    let (status, json) = post_command(&state, &body, &signature).await;

    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["statut"], "executed", "{json}");
    assert_eq!(json["code_retour"], 0, "{json}");
    assert!(
        json["sortie"]
            .as_str()
            .is_some_and(|sortie| !sortie.is_empty()),
        "sortie must be non-empty: {json}"
    );

    let rows = raw_query(&stack.pg_addr, "SELECT status, agent FROM commands").await;
    assert!(
        rows.iter().any(|row| {
            row.get::<_, String>(0) == "executed" && row.get::<_, String>(1) == "agent1"
        }),
        "an executed row for agent1 must be journaled: {rows:?}"
    );
}

#[tokio::test]
async fn l3_full_cycle_through_the_real_stack() {
    if std::env::var("AGENTGATE_PROD_LIKE_INTEGRATION").as_deref() != Ok("1") {
        println!("SKIP: set AGENTGATE_PROD_LIKE_INTEGRATION=1 to run against the real sandboxes");
        return;
    }
    let _serial = SERIAL.lock().await;
    let mut guards: Vec<SandboxGuard> = Vec::new();
    let (stack, signer) = boot(&mut guards).await;
    wait_for_socket(&signer.socket).await;

    let target = stack.target.clone();
    let pair = keypair();
    let config = config_for(
        &stack.bao_addr,
        &stack.pg_addr,
        &stack.redis_addr,
        &signer.socket,
        &stack,
        &pair.public,
        &["docker restart"],
    );
    let state = real_state(config.clone());

    let body = request_body("docker restart nginx", &target, now_secs());
    let signature = sign(&pair.key, body.as_bytes());

    // 1. no grant — the gateway pends and the request becomes visible
    let (status, json) = post_command(&state, &body, &signature).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["statut"], "pending", "{json}");
    assert_eq!(json["code_retour"], 7, "{json}");

    let approvals = build_approval_store(&config).expect("approval store builds");
    let (request, expired) = approvals
        .get("agent1", "docker restart", &target)
        .await
        .expect("approval store read")
        .expect("a pending request must be visible");
    assert_eq!(request.agent, "agent1");
    assert_eq!(request.family, "docker restart");
    assert_eq!(request.target_host, target);
    assert_eq!(request.level, Level::L3);
    assert_eq!(request.command_raw, "docker restart nginx");
    assert!(!expired, "the request is fresh");

    // Approve by placing the grant through the gateway's own Redis grant
    // store — exactly what the CLI's run_approve does (same 2h TTL). The CLI
    // is not invoked here; the grant is what the gateway re-reads on resubmission.
    let grants = build_grant_store(&config).expect("grant store builds");
    grants
        .put(
            &Grant {
                agent: "agent1".into(),
                family: "docker restart".into(),
                target_host: target.clone(),
            },
            Duration::from_secs(7200),
        )
        .await
        .expect("grant put");

    // 3. resubmit — real signer round trip, real OpenBao creds, real SSH target
    let (status, json) = post_command(&state, &body, &signature).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["statut"], "executed", "{json}");
    assert!(
        json["sortie"]
            .as_str()
            .is_some_and(|sortie| !sortie.is_empty()),
        "sortie must be non-empty: {json}"
    );

    // Postgres: the pending + executed rows. Honest check — the gateway writes
    // decision_id = NULL on every command row (api.rs append_record hardcodes it),
    // so an executed row can never carry the auto_grant decision's id — the FK
    // exists but nothing links it. What is asserted is the honest fact: both rows
    // land in the journal, and a matching auto_grant decision row does too.
    // Hash-chain re-verification is covered by logs_postgres_integration.rs —
    // this only proves linkage shape, not a full re-verify.
    let rows = raw_query(
        &stack.pg_addr,
        "SELECT status, prev_hash, hash FROM commands",
    )
    .await;
    assert!(
        rows.len() >= 2,
        "pending + executed rows must be journaled: {rows:?}"
    );
    assert!(
        rows.iter().any(|row| row.get::<_, String>(0) == "pending"),
        "the pending row must be journaled"
    );
    assert!(
        rows.iter().any(|row| row.get::<_, String>(0) == "executed"),
        "the executed row must be journaled"
    );
    let hashes: Vec<String> = rows.iter().map(|row| row.get::<_, String>(2)).collect();
    let genesis_count = rows
        .iter()
        .filter(|row| row.get::<_, String>(1) == GENESIS_HASH)
        .count();
    assert_eq!(genesis_count, 1, "exactly one row chains the genesis");
    for row in &rows {
        let prev_hash = row.get::<_, String>(1);
        let hash = row.get::<_, String>(2);
        assert!(!hash.is_empty(), "every row carries a non-empty hash");
        assert!(
            prev_hash == GENESIS_HASH || hashes.contains(&prev_hash),
            "prev_hash must link back to a row in the table"
        );
    }

    let decisions = raw_query(&stack.pg_addr, "SELECT outcome, agent FROM decisions").await;
    assert!(
        decisions.iter().any(|row| {
            row.get::<_, String>(0) == "auto_grant" && row.get::<_, String>(1) == "agent1"
        }),
        "an auto_grant decision row for agent1 must be journaled: {decisions:?}"
    );
}
