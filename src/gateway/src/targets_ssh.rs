//! SSH adapter for the `TargetExecutor` port. Every command opens a fresh
//! connection to its target, refuses any host key that is not the pinned one
//! (certificates from the server are refused too), authenticates with the
//! throwaway creds and streams stdout/stderr back.

use async_trait::async_trait;
use db::hosts;
use engine::config::{GatewayConfig, HostConfig};
use engine::error::CoreError;
use engine::model::{Command, ExecOutput, SshCreds};
use engine::ports::TargetExecutor;
use russh::client::{self, Handle};
use russh::keys::{
    Certificate, PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate,
};
use russh::{ChannelMsg, Disconnect};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::OnceCell;

/// Global bound on one command — a streaming or stuck command must not
/// pin the handler forever, whatever the inactivity window.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

/// Cap per output stream — beyond it we stop appending and mark the stream
/// truncated. Bounds the audit payload, not the agent's runtime.
const MAX_STREAM_BYTES: usize = 1024 * 1024;

pub struct SshTargetExecutor {
    addr: String,
    hosts: Vec<HostConfig>,
    synced: OnceCell<()>,
}

impl SshTargetExecutor {
    /// `postgres_addr` is a bare host:port — construction does no I/O, it
    /// only proves the addr parses (same contract as the log store in the db crate).
    pub fn from_config(config: &GatewayConfig) -> Result<Self, CoreError> {
        let bad = || CoreError::Config(format!("postgres addr: {}", config.postgres_addr));
        let (_host, port) = config.postgres_addr.rsplit_once(':').ok_or_else(bad)?;
        port.parse::<u16>().map_err(|e| {
            CoreError::Config(format!("postgres addr {}: {e}", config.postgres_addr))
        })?;
        Ok(Self {
            addr: config.postgres_addr.clone(),
            hosts: config.hosts.clone(),
            synced: OnceCell::new(),
        })
    }

    /// Runs once per executor instance; OnceCell serializes concurrent
    /// callers. Config is authoritative: an empty `[[hosts]]` empties the
    /// table, which means SSH nowhere — fail-closed by construction.
    async fn ensure_schema_and_sync(&self) -> Result<(), CoreError> {
        self.synced
            .get_or_try_init(|| async { hosts::seed(&self.addr, self.hosts.clone()).await })
            .await?;
        Ok(())
    }

    /// `target_host` is `"host"` or `"host:port"` — default port 22.
    /// shortcut: IPv4/hostnames only, `[::1]:22`-style input is not parsed —
    /// add bracket handling when IPv6 targets are needed.
    fn target_addr(target_host: &str) -> Result<(String, u16), CoreError> {
        match target_host.rsplit_once(':') {
            Some((host, port)) => {
                let port = port
                    .parse::<u16>()
                    .map_err(|e| CoreError::Ssh(format!("target addr {target_host}: {e}")))?;
                Ok((host.to_string(), port))
            }
            None => Ok((target_host.to_string(), 22)),
        }
    }
}

/// Trusts exactly one key: the pinned raw public key. A server presenting a
/// host certificate is refused — pinning means this key, not a CA's say-so.
struct PinnedServerKey {
    pinned: PublicKey,
}

impl client::Handler for PinnedServerKey {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // key_data only: the presented key carries no comment to match.
        Ok(match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                *key.key_data() == *self.pinned.key_data()
            }
            PublicKeyOrCertificate::Certificate(_) => false,
        })
    }
}

fn append_stream(stream: &mut String, data: &[u8], truncated: &mut bool) {
    if stream.len() >= MAX_STREAM_BYTES {
        return;
    }
    let take = data.len().min(MAX_STREAM_BYTES - stream.len());
    stream.push_str(&String::from_utf8_lossy(&data[..take]));
    if !*truncated && stream.len() >= MAX_STREAM_BYTES {
        stream.push_str("[output truncated]");
        *truncated = true;
    }
}

async fn authenticate_and_exec(
    session: &mut Handle<PinnedServerKey>,
    command: &Command,
    creds: &SshCreds,
) -> Result<ExecOutput, CoreError> {
    let key = PrivateKey::from_openssh(&creds.private_key_pem)
        .map_err(|e| CoreError::Ssh(format!("key parse: {e}")))?;
    let auth = match &creds.certificate_pem {
        Some(pem) => {
            let cert = Certificate::from_openssh(pem)
                .map_err(|e| CoreError::Ssh(format!("cert parse: {e}")))?;
            session
                .authenticate_openssh_cert(creds.username.clone(), Arc::new(key), cert)
                .await
        }
        None => {
            // RSA is not compiled in (no "rsa" feature), so the hash is
            // unused — ed25519 is the only supported raw-key path.
            session
                .authenticate_publickey(
                    creds.username.clone(),
                    PrivateKeyWithHashAlg::new(Arc::new(key), None),
                )
                .await
        }
    }
    .map_err(|e| CoreError::Ssh(format!("auth: {e}")))?;
    if !auth.success() {
        return Err(CoreError::Ssh("auth failed".into()));
    }

    let mut channel = session
        .channel_open_session()
        .await
        .map_err(|e| CoreError::Ssh(format!("channel: {e}")))?;
    channel
        .exec(true, command.raw.as_bytes())
        .await
        .map_err(|e| CoreError::Ssh(format!("exec: {e}")))?;

    let mut out = ExecOutput::default();
    let mut code: Option<i32> = None;
    let mut truncated = false;
    loop {
        let Some(msg) = channel.wait().await else {
            break;
        };
        match msg {
            ChannelMsg::Data { data } => append_stream(&mut out.stdout, &data, &mut truncated),
            ChannelMsg::ExtendedData { data, ext: 1 } => {
                append_stream(&mut out.stderr, &data, &mut truncated)
            }
            // cannot break here — data may still arrive after the exit status
            ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status as i32),
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    out.exit_code = code.ok_or_else(|| CoreError::Ssh("command did not exit cleanly".into()))?;
    Ok(out)
}

#[async_trait]
impl TargetExecutor for SshTargetExecutor {
    async fn execute(&self, command: &Command, creds: &SshCreds) -> Result<ExecOutput, CoreError> {
        self.ensure_schema_and_sync().await?;
        let pinned = hosts::pinned_host_key(&self.addr, &command.target_host).await?;
        // fail closed: no pinned key for this exact target → never connect
        let pinned = pinned.ok_or_else(|| {
            CoreError::Ssh(format!("no pinned host key for {}", command.target_host))
        })?;
        let pinned = PublicKey::from_openssh(&pinned).map_err(|e| {
            CoreError::Ssh(format!("pinned key parse {}: {e}", command.target_host))
        })?;
        let (host, port) = Self::target_addr(&command.target_host)?;

        let config = Arc::new(client::Config {
            // keepalives keep quiet-but-live commands alive; a dead peer is
            // reaped by the inactivity timeout instead of hanging forever
            keepalive_interval: Some(Duration::from_secs(10)),
            inactivity_timeout: Some(Duration::from_secs(30)),
            ..Default::default()
        });

        // Bounded: a wedged target must not hang the gateway.
        let mut session = tokio::time::timeout(
            Duration::from_secs(2),
            client::connect(config, (host.clone(), port), PinnedServerKey { pinned }),
        )
        .await
        .map_err(|_| CoreError::Ssh(format!("connect {host}:{port}: timed out")))?
        .map_err(|e| CoreError::Ssh(format!("connect {host}:{port}: {e}")))?;

        let outcome = match tokio::time::timeout(
            COMMAND_TIMEOUT,
            authenticate_and_exec(&mut session, command, creds),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(CoreError::Ssh(format!(
                "command timed out after {}s",
                COMMAND_TIMEOUT.as_secs()
            ))),
        };
        // always disconnect; failure is moot — dropping the handle closes too
        let _ = session
            .disconnect(Disconnect::ByApplication, "gateway", "English")
            .await;
        outcome
    }
}

/// Factory mirroring `build_log_store` — not wired into the binary yet.
pub fn build_target_executor(config: &GatewayConfig) -> Result<Box<dyn TargetExecutor>, CoreError> {
    Ok(Box::new(SshTargetExecutor::from_config(config)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::client::Handler as _;

    fn toml_with_ssh(hosts: &str) -> GatewayConfig {
        GatewayConfig::from_toml(&format!(
            r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
{hosts}"#
        ))
        .expect("config must parse")
    }

    /// OpenSSH line of a fresh ed25519 key, generated with the workspace's
    /// ssh-key 0.6 and parsed back by russh's 0.7 — proves the wire format
    /// is the only contract between them.
    fn fresh_key_openssh() -> String {
        let key = ssh_key::PrivateKey::random(&mut rand_core::OsRng, ssh_key::Algorithm::Ed25519)
            .expect("ed25519 keygen");
        key.public_key().to_openssh().expect("openssh line")
    }

    #[test]
    fn builds_from_bare_host_port_without_io() {
        // construction is lazy — no postgres, no sshd needs to be listening
        let cfg =
            toml_with_ssh("[[hosts]]\nhost = \"machineA\"\nhost_key = \"ssh-ed25519 AAAA x\"\n");
        assert!(build_target_executor(&cfg).is_ok());
    }

    #[test]
    fn unparseable_addr_is_a_config_error() {
        let mut cfg = toml_with_ssh("");
        cfg.postgres_addr = "[:::bad]".into();
        let err = match build_target_executor(&cfg) {
            Ok(_) => panic!("bad addr must not construct"),
            Err(e) => e,
        };
        assert!(matches!(err, CoreError::Config(_)), "{err}");
    }

    #[test]
    fn target_addr_defaults_to_22() {
        assert_eq!(
            SshTargetExecutor::target_addr("machineA").unwrap(),
            ("machineA".into(), 22)
        );
        assert_eq!(
            SshTargetExecutor::target_addr("machineA:2222").unwrap(),
            ("machineA".into(), 2222)
        );
        let err = SshTargetExecutor::target_addr("machineA:notaport").unwrap_err();
        assert!(matches!(err, CoreError::Ssh(_)), "{err}");
    }

    #[tokio::test]
    async fn check_server_key_accepts_only_the_pinned_raw_key() {
        let pinned_line = fresh_key_openssh();
        let other_line = fresh_key_openssh();
        let pinned = PublicKey::from_openssh(&pinned_line).expect("pinned parses");

        let mut handler = PinnedServerKey { pinned };
        let presented = PublicKey::from_openssh(&pinned_line).expect("presented parses");
        assert!(
            handler
                .check_server_key(&presented.into())
                .await
                .expect("no error"),
            "identical key must be accepted"
        );

        let other = PublicKey::from_openssh(&other_line).expect("other parses");
        assert!(
            !handler
                .check_server_key(&other.into())
                .await
                .expect("no error"),
            "a different key must be refused"
        );

        // a server certificate is refused even when its inner key is the pinned one —
        // built entirely with the workspace's ssh-key 0.6, handed to russh as text
        let ca = ssh_key::PrivateKey::random(&mut rand_core::OsRng, ssh_key::Algorithm::Ed25519)
            .expect("ca keygen");
        let subject = ssh_key::PublicKey::from_openssh(&pinned_line).expect("subject parses");
        let mut builder = ssh_key::certificate::Builder::new_with_random_nonce(
            &mut rand_core::OsRng,
            subject,
            0,
            u64::MAX / 2,
        )
        .expect("builder");
        builder.valid_principal("agent").expect("principal");
        let cert = builder.sign(&ca).expect("cert signs");
        let cert = Certificate::from_openssh(&cert.to_openssh().expect("cert openssh"))
            .expect("russh parses the cert");
        assert!(
            !handler
                .check_server_key(&cert.into())
                .await
                .expect("no error"),
            "host certificates must be refused"
        );
    }

    #[test]
    fn append_stream_caps_output_and_marks_truncated() {
        let mut stream = String::new();
        let mut truncated = false;
        let chunk = vec![b'a'; MAX_STREAM_BYTES - 10];
        append_stream(&mut stream, &chunk, &mut truncated);
        assert!(!truncated);
        append_stream(&mut stream, &[b'b'; 100], &mut truncated);
        assert!(truncated, "cap reached marks the stream truncated");
        assert!(stream.ends_with("[output truncated]"));
        assert!(stream.len() <= MAX_STREAM_BYTES + "[output truncated]".len());
        // further data is dropped, the marker is not duplicated
        let before = stream.len();
        append_stream(&mut stream, &[b'c'; 100], &mut truncated);
        assert_eq!(stream.len(), before);
    }

    #[tokio::test]
    async fn unreachable_postgres_fails_closed_as_ssh_error() {
        let store = build_target_executor(&toml_with_ssh("")).expect("store");
        let err = store
            .execute(
                &Command {
                    agent: "harnessA".into(),
                    target_host: "machineA".into(),
                    user: "agent".into(),
                    raw: "echo hi".into(),
                },
                &SshCreds {
                    username: "agent".into(),
                    private_key_pem: String::new(),
                    certificate_pem: None,
                },
            )
            .await
            .expect_err("dead postgres must fail");
        assert!(matches!(err, CoreError::Ssh(_)), "{err}");
    }
}
