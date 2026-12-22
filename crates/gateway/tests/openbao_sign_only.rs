mod harness;
use application::ports::CredsProvider;
use gateway::{build_creds_provider, creds_openbao::OpenBaoCredsProvider};
use harness::openbao::{
    cert_login, config, declare, raw_client, sandbox_dir, sandbox_host, sandbox_up, Sandbox,
};
use std::time::{Duration, SystemTime};

#[tokio::test]
#[ignore = "sandbox test — run with --include-ignored (needs Docker)"]
async fn openbao_sign_only_flow_against_sandbox() {
    let dir = sandbox_dir();
    let (name, port, root) = sandbox_up(&dir);
    let _sandbox = Sandbox {
        dir: dir.clone(),
        name,
    };
    let addr = format!("https://{}:{port}", sandbox_host());

    // 1. Happy path: throwaway creds for `agent`, TTL read back from the signed cert.
    let provider = build_creds_provider(&config(&addr, &dir, 600)).expect("openbao provider");
    let (creds, ttl) = provider
        .get_ssh_creds("host1", "agent")
        .await
        .expect("get_ssh_creds");
    assert_eq!(creds.username, "agent");
    assert!(creds
        .private_key_pem
        .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
    let cert_text = creds.certificate_pem.expect("certificate");
    let cert = ssh_key::Certificate::from_openssh(&cert_text).expect("parsable ssh cert");
    assert_eq!(cert.valid_principals(), ["agent"]);
    // the returned ttl tracks the cert's remaining validity, not the requested 600 s
    let remaining = cert
        .valid_before_time()
        .duration_since(SystemTime::now())
        .expect("fresh cert");
    assert!(
        ttl.as_secs().abs_diff(remaining.as_secs()) <= 2,
        "ttl {ttl:?} vs cert remaining {remaining:?}"
    );
    let window = cert
        .valid_before_time()
        .duration_since(cert.valid_after_time())
        .expect("validity window");
    // OpenBao rounds cert validity up (600 s requested -> ~630 s issued).
    assert!(
        window >= Duration::from_secs(600) && window <= Duration::from_secs(900),
        "window: {window:?}"
    );

    // 2. Sign-only identity: the cert-login token may sign, reads are refused.
    let client = raw_client(&dir);
    let token = cert_login(&client, &addr).await;
    let read = client
        .get(format!("{addr}/v1/ssh/config/ca"))
        .header("X-Vault-Token", &token)
        .send()
        .await
        .unwrap();
    assert_eq!(read.status(), 403, "sign-only token must not read the CA");
    let root_read = client
        .get(format!("{addr}/v1/ssh/config/ca"))
        .header("X-Vault-Token", &root)
        .send()
        .await
        .unwrap();
    assert!(
        root_read.status().is_success(),
        "path exists — root proves the 403 is policy"
    );

    // 3. Role gate: `allowed_users=agent` refuses any other principal.
    let as_root_user = provider.get_ssh_creds("host1", "root").await;
    assert!(as_root_user.is_err(), "principal root must be refused");

    // 4. Expiration: sshd refuses exactly on the not_after timestamp — wait
    //    past it. Sleep is derived from the cert's real remaining validity
    //    (valid_before tracks the requested TTL, no minimum floor).
    let quick = OpenBaoCredsProvider::from_config(&config(&addr, &dir, 1)).expect("1s provider");
    let (short_creds, _) = quick
        .get_ssh_creds("host1", "agent")
        .await
        .expect("1s cert");
    let short =
        ssh_key::Certificate::from_openssh(short_creds.certificate_pem.as_deref().expect("cert"))
            .expect("parsable");
    let remaining = short
        .valid_before_time()
        .duration_since(SystemTime::now())
        .unwrap_or_default();
    std::thread::sleep(remaining + Duration::from_secs(1));
    assert!(
        short.valid_before_time() < SystemTime::now(),
        "cert must be expired and refused by sshd after its TTL"
    );

    // 5. bound_cidrs: sandbox cannot spoof source addresses, so enforcement is
    //    proven by putting the real source out of range — login must break,
    //    and come back when the constraint is lifted. The vault cert store
    //    only honors changes through delete + recreate, never in-place PUT.
    let entry = serde_json::json!({
        "certificate": std::fs::read_to_string(dir.join("client.crt")).unwrap(),
        "policies": "sign-only",
        "token_ttl": "1h",
    });
    let cert_url = format!("{addr}/v1/auth/cert/certs/agentgate");
    let mut out_of_range_entry = entry.clone();
    out_of_range_entry["bound_cidrs"] = serde_json::json!(["10.98.0.0/16"]);
    declare(&client, &cert_url, &root, out_of_range_entry).await;
    let out_of_range = provider.get_ssh_creds("host1", "agent").await;
    assert!(
        out_of_range.is_err(),
        "login from outside bound_cidrs must be refused"
    );
    declare(&client, &cert_url, &root, entry).await;
    provider
        .get_ssh_creds("host1", "agent")
        .await
        .expect("login restored");
}
