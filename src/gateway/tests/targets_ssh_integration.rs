//! Integration test against throwaway sandboxes on the dind test daemon:
//! alpine sshd (the target) + Postgres 16 (where the adapter pins host keys
//! — execute() reads them from there, so both must run). Ignored by default;
//! run with `cargo test -- --include-ignored` (needs Docker).

use domain::config::GatewayConfig;
use domain::model::{Command, SshCreds};
use gateway::build_target_executor;
use std::path::{Path, PathBuf};
use std::process::Command as Shell;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

struct Sandboxes {
    ssh_dir: PathBuf,
    ssh_name: String,
    pg_dir: Option<PathBuf>,
    pg_name: Option<String>,
}

impl Drop for Sandboxes {
    /// Runs even on panic unwind — the host must not keep the containers.
    fn drop(&mut self) {
        let entries: [(&str, &Path, &str); 2] = [
            ("ssh_sandbox.sh", &self.ssh_dir, &self.ssh_name),
            (
                "postgres_sandbox.sh",
                self.pg_dir.as_deref().unwrap_or(Path::new("")),
                self.pg_name.as_deref().unwrap_or(""),
            ),
        ];
        for (script, dir, name) in entries {
            if name.is_empty() {
                continue;
            }
            let status = Shell::new("bash")
                .arg(test_path(script))
                .args(["down", &dir.to_string_lossy(), name])
                .status();
            match status {
                Ok(s) if s.success() => println!("sandbox {name} cleaned up"),
                other => eprintln!("CLEANUP FAILED for {name}: {other:?}"),
            }
        }
    }
}

fn test_path(file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/{file}"))
}

fn sandbox_host() -> String {
    std::env::var("AGENTGATE_TEST_HOST").unwrap_or_else(|_| "dind".into())
}

fn sandbox_dir(prefix: &str) -> PathBuf {
    let target = std::env::var("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"));
    // nanosecond suffix: tests in one binary share a pid but own their sandbox
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    target.join(format!("{prefix}-sandbox-{}-{nanos}", std::process::id()))
}

/// Runs a sandbox script's `up` and parses its KEY=VALUE report.
fn sandbox_up(script: &str, dir: &Path, extra_arg: Option<&str>) -> Vec<(String, String)> {
    let mut cmd = Shell::new("bash");
    cmd.arg(test_path(script))
        .args(["up", &dir.to_string_lossy()]);
    if let Some(arg) = extra_arg {
        cmd.arg(arg);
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

fn report<'a>(report: &'a [(String, String)], key: &str) -> &'a str {
    report
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .unwrap_or_else(|| panic!("sandbox report missing {key}"))
}

/// Swap one base64 char in the key blob — decodes to a well-formed but
/// different key, so the mismatch path is exercised, not a parse error.
fn tamper_host_key(line: &str) -> String {
    let mut parts: Vec<&str> = line.split_whitespace().collect();
    assert!(parts.len() >= 2, "openssh key line expected: {line}");
    let mut blob: Vec<char> = parts[1].chars().collect();
    let mid = blob.len() / 2;
    blob[mid] = if blob[mid] == 'A' { 'B' } else { 'A' };
    let tampered_blob: String = blob.into_iter().collect();
    parts[1] = &tampered_blob;
    parts.join(" ")
}

fn config(postgres_addr: &str, hosts: &[(&str, &str)]) -> GatewayConfig {
    let mut toml = format!(
        r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "{postgres_addr}"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
"#
    );
    for (host, key) in hosts {
        toml.push_str(&format!(
            "\n[[hosts]]\nhost = \"{host}\"\nhost_key = \"{key}\"\n"
        ));
    }
    GatewayConfig::from_toml(&toml).expect("sandbox config must parse")
}

fn command(target_host: &str, raw: &str) -> Command {
    Command {
        agent: "agent1".into(),
        target_host: target_host.into(),
        user: "agent".into(),
        raw: raw.into(),
    }
}

#[tokio::test]
#[ignore = "sandbox test — run with --include-ignored (needs Docker)"]
async fn ssh_target_executor_against_sandbox() {
    // throwaway client keypair + self-signed CA cert for user `agent` —
    // the same shapes OpenBao produces in prod
    let mut rng = rand_core::OsRng;
    let client_key =
        ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519).expect("client keygen");
    let ca_key =
        ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519).expect("ca keygen");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut builder = ssh_key::certificate::Builder::new_with_random_nonce(
        &mut rng,
        client_key.public_key(),
        now - 60,
        now + 3600,
    )
    .expect("cert builder");
    builder.valid_principal("agent").expect("principal");
    let cert = builder.sign(&ca_key).expect("cert signs");
    let creds = SshCreds {
        username: "agent".into(),
        private_key_pem: client_key
            .to_openssh(ssh_key::LineEnding::LF)
            .expect("private pem")
            .to_string(),
        certificate_pem: Some(cert.to_openssh().expect("cert openssh")),
    };

    // the CA public key is what the sandbox trusts: raw-key fallback plus
    // TrustedUserCAKeys for the cert auth this flow uses
    let ca_pub = ca_key.public_key().to_openssh().expect("ca pub");
    let ssh_dir = sandbox_dir("ssh");
    let pg_dir = sandbox_dir("pg");
    let ssh_report = sandbox_up("ssh_sandbox.sh", &ssh_dir, Some(&ca_pub));
    // guard the ssh container immediately: if the postgres sandbox below
    // fails to start, its Drop must still remove the ssh container
    let mut sandboxes = Sandboxes {
        ssh_name: report(&ssh_report, "NAME").to_string(),
        ssh_dir: ssh_dir.clone(),
        pg_dir: None,
        pg_name: None,
    };
    let pg_report = sandbox_up("postgres_sandbox.sh", &pg_dir, None);
    let ssh_port: u16 = report(&ssh_report, "PORT").parse().expect("numeric port");
    let host_key = report(&ssh_report, "HOSTKEY").to_string();
    sandboxes.pg_name = Some(report(&pg_report, "NAME").to_string());
    sandboxes.pg_dir = Some(pg_dir.clone());
    let _sandboxes = sandboxes;

    let host = sandbox_host();
    let target = format!("{host}:{ssh_port}");
    let unreachable = format!("{host}:19999");
    let unpinned = format!("{host}:18999");
    // the pinned unreachable target has nothing listening — the bounded-failure case
    let cfg = config(
        &format!("{host}:{}", report(&pg_report, "PORT")),
        &[(&target, &host_key), (&unreachable, &host_key)],
    );
    stores::migrate(&cfg).await.expect("schema migrates");
    let executor = build_target_executor(&cfg).expect("ssh target executor");

    // 1. stdout + clean exit
    let out = executor
        .execute(&command(&target, "echo hello"), &creds)
        .await
        .expect("echo must execute");
    assert!(out.stdout.contains("hello"), "stdout: {:?}", out.stdout);
    assert_eq!(out.exit_code, 0);

    // 2. the target's exit code is carried back verbatim
    let out = executor
        .execute(&command(&target, "exit 42"), &creds)
        .await
        .expect("exit 42 must execute");
    assert_eq!(out.exit_code, 42);

    // 3. stderr arrives on the stderr channel (ext == 1), not stdout
    let out = executor
        .execute(&command(&target, "echo err >&2"), &creds)
        .await
        .expect("stderr echo must execute");
    assert!(out.stderr.contains("err"), "stderr: {:?}", out.stderr);

    // 4. a tampered pinned key must refuse the connection mid-handshake
    let tampered = config(
        &format!("{host}:{}", report(&pg_report, "PORT")),
        &[
            (&target, &tamper_host_key(&host_key)),
            (&unreachable, &host_key),
        ],
    );
    let tampered_executor = build_target_executor(&tampered).expect("tampered executor builds");
    let err = tampered_executor
        .execute(&command(&target, "echo hello"), &creds)
        .await
        .expect_err("a mismatched host key must refuse the connection");
    assert!(matches!(err, domain::error::CoreError::Ssh(_)), "{err}");

    // 5. fail closed: a target that was never pinned is refused before connect
    let err = executor
        .execute(&command(&unpinned, "echo hello"), &creds)
        .await
        .expect_err("unpinned host must be refused");
    assert!(format!("{err}").contains("no pinned host key"), "{err}");

    // 6. pinned but unreachable: refused fast, never a hang (2 s connect cap)
    let start = Instant::now();
    let err = executor
        .execute(&command(&unreachable, "echo hello"), &creds)
        .await
        .expect_err("nothing listens on 19999");
    let elapsed = start.elapsed();
    assert!(matches!(err, domain::error::CoreError::Ssh(_)), "{err}");
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "unbounded wait: {elapsed:?}"
    );
}
