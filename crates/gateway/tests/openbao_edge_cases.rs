mod harness;
use application::ports::CredsProvider;
use domain::error::CoreError;
use gateway::{build_creds_provider, creds_openbao::OpenBaoCredsProvider};
use harness::openbao::{
    config, declare, issue_undeclared_client_cert, raw_client, sandbox_dir, sandbox_host,
    sandbox_up, Sandbox,
};
use std::time::Duration;

#[tokio::test]
#[ignore = "sandbox test — run with --include-ignored (needs Docker)"]
async fn openbao_edge_cases_against_sandbox() {
    let dir = sandbox_dir();
    let (name, port, root) = sandbox_up(&dir);
    let _sandbox = Sandbox {
        dir: dir.clone(),
        name,
    };
    let addr = format!("https://{}:{port}", sandbox_host());
    let provider = build_creds_provider(&config(&addr, &dir, 600)).expect("openbao provider");

    // 1. Truly throwaway: two consecutive calls must produce two
    //    different private keys and two different certificates (no key cache).
    let (first, _) = provider
        .get_ssh_creds("host1", "agent")
        .await
        .expect("first creds");
    let (second, _) = provider
        .get_ssh_creds("host1", "agent")
        .await
        .expect("second creds");
    assert_ne!(
        first.private_key_pem, second.private_key_pem,
        "private key must be freshly generated per call"
    );
    let cert1 = first.certificate_pem.expect("cert 1");
    let cert2 = second.certificate_pem.expect("cert 2");
    assert_ne!(cert1, cert2, "certificate must bind a fresh public key");

    // 2. Interop: `ssh -i` consumes the bare openssh cert line
    //    (no PEM armor); the private key must be a valid ed25519 PEM.
    assert!(
        cert2.starts_with("ssh-ed25519-cert-v01@openssh.com "),
        "cert must be a bare openssh line: {cert2}"
    );
    assert!(!cert2.contains("-----BEGIN"), "no PEM armor for ssh -i");
    let key =
        ssh_key::PrivateKey::from_openssh(&second.private_key_pem).expect("private key must parse");
    assert_eq!(key.algorithm(), ssh_key::Algorithm::Ed25519);

    // 3. Sign refused: unknown role → readable CoreError, no panic.
    let mut ghost_cfg = config(&addr, &dir, 600);
    ghost_cfg.bao_ssh_sign_role = "ghost-role".into();
    let ghost = OpenBaoCredsProvider::from_config(&ghost_cfg).expect("ghost provider");
    let err = ghost
        .get_ssh_creds("host1", "agent")
        .await
        .expect_err("unknown role must be refused");
    assert!(matches!(err, CoreError::Creds(_)), "{err}");
    assert!(err.to_string().contains("ssh/sign/ghost-role"), "{err}");

    // 4. Login refused: client cert signed by the CA but never declared in
    //    auth/cert → CoreError naming the login endpoint.
    let (ghost_key, ghost_crt) = issue_undeclared_client_cert(&dir);
    let mut unlisted = config(&addr, &dir, 600);
    unlisted.bao_client_cert = Some(ghost_crt);
    unlisted.bao_client_key = Some(ghost_key);
    let unlisted = OpenBaoCredsProvider::from_config(&unlisted).expect("ghost identity constructs");
    let err = unlisted
        .get_ssh_creds("host1", "agent")
        .await
        .expect_err("undeclared client cert must be refused");
    assert!(matches!(err, CoreError::Creds(_)), "{err}");
    assert!(err.to_string().contains("auth/cert/login"), "{err}");

    // 5. No token cache: shrink the identity's login token to 1 s —
    //    a call made after it dies only succeeds if the provider re-logs in.
    //    (Structural proof too: OpenBaoCredsProvider has no token/cache field
    //    and &self forbids mutating state.)
    let client = raw_client(&dir);
    let cert_url = format!("{addr}/v1/auth/cert/certs/agentgate");
    let short_ttl = serde_json::json!({
        "certificate": std::fs::read_to_string(dir.join("client.crt")).unwrap(),
        "policies": "sign-only",
        "token_ttl": "1s",
    });
    declare(&client, &cert_url, &root, short_ttl).await;
    provider
        .get_ssh_creds("host1", "agent")
        .await
        .expect("login with 1s token");
    std::thread::sleep(Duration::from_secs(2));
    provider
        .get_ssh_creds("host1", "agent")
        .await
        .expect("second call must re-login — a cached token would be expired");
    let restored = serde_json::json!({
        "certificate": std::fs::read_to_string(dir.join("client.crt")).unwrap(),
        "policies": "sign-only",
        "token_ttl": "1h",
    });
    declare(&client, &cert_url, &root, restored).await;
}
