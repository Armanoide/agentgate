//! One test per port trait, run against its in-memory adapter.

use application::ports::{CredsProvider, SignerClient, TargetExecutor};
use domain::model::{Command, SignatureRequest};
use memory::{MemoryCredsProvider, MemorySignerClient, MemoryTargetExecutor};
use std::time::Duration;

#[tokio::test]
async fn memory_creds_provider_returns_throwaway_creds() {
    let provider = MemoryCredsProvider;
    let (creds, ttl) = provider.get_ssh_creds("host1", "agent").await.unwrap();
    assert_eq!(creds.username, "agent");
    assert!(creds.certificate_pem.is_some());
    assert_eq!(ttl, Duration::from_secs(600));
}

#[tokio::test]
async fn memory_signer_client_returns_signature() {
    let client = MemorySignerClient;
    let sig = client
        .sign(&SignatureRequest {
            agent: "agent1".into(),
            family: "docker restart".into(),
            target_host: "host1".into(),
            host_key: "ssh-ed25519 AAAA_TEST host1".into(),
            command_raw: "docker restart nginx".into(),
        })
        .await
        .unwrap();
    assert_eq!(sig.len(), 64);
}

#[tokio::test]
async fn memory_target_executor_executes_without_ssh() {
    let executor = MemoryTargetExecutor;
    let out = executor
        .execute(
            &Command {
                agent: "agent1".into(),
                target_host: "host1".into(),
                user: "agent".into(),
                raw: "df -h".into(),
            },
            &domain::model::SshCreds {
                username: "agent".into(),
                private_key_pem: String::new(),
                certificate_pem: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(out.exit_code, 0);
    assert!(out.stdout.contains("df -h"));
}
