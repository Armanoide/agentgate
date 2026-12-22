use super::*;

fn config_with_provider(provider: &str) -> GatewayConfig {
    let toml = format!(
        r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
creds_provider = "{provider}"
"#
    );
    GatewayConfig::from_toml(&toml).expect("config must parse")
}

#[test]
fn unimplemented_providers_refuse_at_construction() {
    for provider in ["local", "bitwarden", "infisical"] {
        let err = match build_creds_provider(&config_with_provider(provider)) {
            Ok(_) => panic!("{provider} must not construct"),
            Err(e) => e,
        };
        let msg = err.to_string();
        assert!(msg.contains("not implemented"), "{provider}: {msg}");
    }
}

#[test]
fn openbao_without_cert_paths_is_a_config_error() {
    let err = match build_creds_provider(&config_with_provider("openbao")) {
        Ok(_) => panic!("openbao without cert paths must not construct"),
        Err(e) => e,
    };
    assert!(matches!(err, CoreError::Config(_)), "{err}");
    assert!(err.to_string().contains("bao_client_cert"), "{err}");
}

#[test]
fn missing_cert_file_is_a_config_error_naming_the_path() {
    let mut cfg = config_with_provider("openbao");
    cfg.bao_client_cert = Some(PathBuf::from("/nonexistent/agentgate-client.crt"));
    let err = match build_creds_provider(&cfg) {
        Ok(_) => panic!("missing cert file must not construct"),
        Err(e) => e,
    };
    assert!(matches!(err, CoreError::Config(_)), "{err}");
    assert!(
        err.to_string()
            .contains("/nonexistent/agentgate-client.crt"),
        "{err}"
    );
}

// Self-signed throwaway fixture — construction only, the vault behind it
// is a closed port: no docker, no sandbox needed for this failure path.
const DEAD_CERT: &str = r#"-----BEGIN CERTIFICATE-----
MIIBfzCCASWgAwIBAgIUMUbkn4PdlPLbKwxHh4floaVuFY4wCgYIKoZIzj0EAwIw
FTETMBEGA1UEAwwKZGVhZC12YXVsdDAeFw0yNjExMjcwMDA5MzdaFw0zNjExMjQw
MDA5MzdaMBUxEzARBgNVBAMMCmRlYWQtdmF1bHQwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAASFh56C7/D9rJ5LeyVK9FqbKO4EHu31lqrmkurQoCDz1jnCqYDfXmlu
Hf1ojDudnH0xUT8jkpvrrU8KvxoSU6Mro1MwUTAdBgNVHQ4EFgQUO5VZNG3hEdmt
I9zeStSDhgzHc7UwHwYDVR0jBBgwFoAUO5VZNG3hEdmtI9zeStSDhgzHc7UwDwYD
VR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiEAti1+MLbItdtbiF2h5/dO
BBevsKeVyL56aGSbQBym70YCIDHy4jHj1DKWZ9LMQgkaPYmA8IGW7sy5vo69GvA4
6Km+
-----END CERTIFICATE-----"#;

const DEAD_KEY: &str = r#"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgPVrc4WkU4O2z+kvh
t2wJVQthLGeyk3llnRvWhsJuPEShRANCAASFh56C7/D9rJ5LeyVK9FqbKO4EHu31
lqrmkurQoCDz1jnCqYDfXmluHf1ojDudnH0xUT8jkpvrrU8KvxoSU6Mr
-----END PRIVATE KEY-----"#;

#[tokio::test]
async fn unreachable_vault_yields_bounded_creds_error() {
    let dir = std::env::temp_dir().join(format!("agentgate-dead-bao-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("client.crt"), DEAD_CERT).unwrap();
    std::fs::write(dir.join("client.key"), DEAD_KEY).unwrap();
    std::fs::write(dir.join("ca.crt"), DEAD_CERT).unwrap();
    let addr = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!(
            "https://127.0.0.1:{}",
            listener.local_addr().unwrap().port()
        )
    }; // listener dropped — nothing listens on that port anymore
    let toml = format!(
        r#"listen = "127.0.0.1:8443"
bao_addr = "{addr}"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
bao_client_cert = "{d}/client.crt"
bao_client_key = "{d}/client.key"
bao_ca_cert = "{d}/ca.crt"
"#,
        d = dir.display()
    );
    let cfg = GatewayConfig::from_toml(&toml).expect("config must parse");
    let provider = build_creds_provider(&cfg).expect("valid pems must construct");
    let start = std::time::Instant::now();
    let err = provider
        .get_ssh_creds("host1", "agent")
        .await
        .expect_err("dead vault must fail, not panic");
    let elapsed = start.elapsed();
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(matches!(err, CoreError::Creds(_)), "{err}");
    assert!(err.to_string().contains("auth/cert/login"), "{err}");
    // the client carries a 10 s timeout — failure must be bounded, never a hang
    assert!(
        elapsed < Duration::from_secs(10),
        "unbounded wait: {elapsed:?}"
    );
}

// Regression: the error-body excerpt is truncated by *chars*, not bytes —
// a byte slice at 300 would land inside the rocket and panic the gateway.
#[tokio::test]
async fn non_ascii_error_body_is_truncated_to_300_chars_without_panic() {
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    }; // listener dropped — node owns the port from here on
    let script = std::env::temp_dir().join(format!("agentgate-utf8-body-{port}.js"));
    std::fs::write(
        &script,
        format!(
            "const http=require('http');\nhttp.createServer((req,res)=>{{res.writeHead(500,{{'Content-Type':'text/plain; charset=utf-8'}});res.write('x'+'\\u{{1F680}}'.repeat(250)+'\\u00e9'.repeat(60)+'ENDMARKER');res.end();}}).listen({port});\n"
        ),
    )
    .unwrap();
    let mut server = std::process::Command::new("node")
        .arg(&script)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("node server must spawn");
    for _ in 0..50 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    let dir = std::env::temp_dir().join(format!("agentgate-utf8-bao-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("client.crt"), DEAD_CERT).unwrap();
    std::fs::write(dir.join("client.key"), DEAD_KEY).unwrap();
    std::fs::write(dir.join("ca.crt"), DEAD_CERT).unwrap();
    let toml = format!(
        r#"listen = "127.0.0.1:8443"
bao_addr = "http://127.0.0.1:{port}"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
bao_client_cert = "{d}/client.crt"
bao_client_key = "{d}/client.key"
bao_ca_cert = "{d}/ca.crt"
"#,
        d = dir.display()
    );
    let cfg = GatewayConfig::from_toml(&toml).expect("config must parse");
    let provider = build_creds_provider(&cfg).expect("provider must construct");

    let err = provider
        .get_ssh_creds("host1", "agent")
        .await
        .expect_err("HTTP 500 must yield an error, not a panic");

    // teardown before asserts — nothing leaks when an assert fails
    server.kill().unwrap();
    server.wait().unwrap();
    std::fs::remove_file(&script).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();

    assert!(matches!(err, CoreError::Creds(_)), "{err}");
    let msg = err.to_string();
    // body is 320 chars; the excerpt keeps exactly the first 300
    let expected = format!("x{}{}", "🚀".repeat(250), "é".repeat(49));
    assert_eq!(expected.chars().count(), 300, "fixture is 300 chars");
    assert!(
        msg.ends_with(&expected),
        "excerpt must be the first 300 chars: {msg}"
    );
    assert!(!msg.contains("ENDMARKER"), "body must be truncated: {msg}");
}
