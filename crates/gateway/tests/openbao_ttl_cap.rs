mod harness;
use application::ports::CredsProvider;
use domain::error::CoreError;
use gateway::creds_openbao::OpenBaoCredsProvider;
use harness::openbao::{config, raw_client, sandbox_dir, sandbox_host, sandbox_up, Sandbox};
use std::time::SystemTime;

#[tokio::test]
#[ignore = "sandbox test — run with --include-ignored (needs Docker)"]
async fn openbao_ttl_capped_by_role_max_ttl_against_sandbox() {
    let dir = sandbox_dir();
    let (name, port, root) = sandbox_up(&dir);
    let _sandbox = Sandbox {
        dir: dir.clone(),
        name,
    };
    let addr = format!("https://{}:{port}", sandbox_host());

    // A role whose max_ttl (300 s) caps below the ttl the provider requests
    // (600 s): the returned ttl must follow the signed cert, not the request.
    // The sign-only policy must cover the new path too — root widens it to
    // prove both roles sign under one identity.
    let client = raw_client(&dir);
    let resp = client
        .post(format!("{addr}/v1/sys/policies/acl/sign-only"))
        .header("X-Vault-Token", &root)
        .json(&serde_json::json!({
            "policy": "path \"ssh/sign/ssh-client-sign\" { capabilities = [\"update\"] }\npath \"ssh/sign/capped\" { capabilities = [\"update\"] }",
        }))
        .send()
        .await
        .unwrap();
    assert!(
        resp.status().is_success(),
        "widen sign-only: {}",
        resp.status()
    );
    let resp = client
        .post(format!("{addr}/v1/ssh/roles/capped"))
        .header("X-Vault-Token", &root)
        .json(&serde_json::json!({
            "key_type": "ca",
            "allowed_users": "agent",
            "ttl": "300s",
            "max_ttl": "300s",
            "allow_user_certificates": true,
        }))
        .send()
        .await
        .unwrap();
    assert!(
        resp.status().is_success(),
        "create capped role: {}",
        resp.status()
    );

    // Bao does not clamp an over-cap request — it refuses at sign time.
    // The gateway must surface that refusal, never fall back silently.
    let mut cfg = config(&addr, &dir, 600);
    cfg.bao_ssh_sign_role = "capped".into();
    let provider = OpenBaoCredsProvider::from_config(&cfg).expect("capped provider");
    let err = provider
        .get_ssh_creds("host1", "agent")
        .await
        .expect_err("ttl 600 above role max_ttl 300 must be refused");
    assert!(matches!(err, CoreError::Creds(_)), "{err}");
    assert!(err.to_string().contains("ssh/sign/capped"), "{err}");

    // Derivation proof: tune the mount default to 1800 s, then request ttl 0 —
    // Bao resolves its own default (~1800 s), far from the requested 0. The
    // returned ttl must track the signed cert, not the request (echo = 0 s).
    let resp = client
        .post(format!("{addr}/v1/sys/mounts/ssh/tune"))
        .header("X-Vault-Token", &root)
        .json(&serde_json::json!({"default_lease_ttl": "1800s"}))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "tune mount: {}", resp.status());
    cfg = config(&addr, &dir, 0);
    let zero = OpenBaoCredsProvider::from_config(&cfg).expect("ttl-0 provider");
    let (creds, ttl) = zero
        .get_ssh_creds("host1", "agent")
        .await
        .expect("ttl-0 creds");
    let cert = ssh_key::Certificate::from_openssh(creds.certificate_pem.as_deref().expect("cert"))
        .expect("parsable");
    let remaining = cert
        .valid_before_time()
        .duration_since(SystemTime::now())
        .expect("fresh cert");
    assert!(
        ttl.as_secs().abs_diff(remaining.as_secs()) <= 2,
        "ttl {ttl:?} vs cert remaining {remaining:?}"
    );
    assert!(
        ttl.as_secs() >= 1500 && ttl.as_secs() <= 2100,
        "ttl {ttl:?} must track the mount-default cert (~1800s), not echo the requested 0s"
    );
}
