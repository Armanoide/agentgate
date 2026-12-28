use super::*;

const MINIMAL: &str = r#"
listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
"#;

#[test]
fn parse_host_port_splits_bare_host_and_port() {
    assert_eq!(
        parse_host_port("127.0.0.1:6379").unwrap(),
        ("127.0.0.1", 6379)
    );
    assert_eq!(parse_host_port("host1:2222").unwrap(), ("host1", 2222));
    assert_eq!(parse_host_port(":6379").unwrap(), ("", 6379));
    for bad in ["127.0.0.1", "host:notaport", "host:"] {
        assert!(
            matches!(parse_host_port(bad), Err(CoreError::Config(_))),
            "{bad}"
        );
    }
}

#[test]
fn parses_valid_config_with_empty_matrix() {
    let cfg = GatewayConfig::from_toml(MINIMAL).expect("minimal config must parse");
    assert_eq!(cfg.listen, "127.0.0.1:8443");
    assert_eq!(cfg.redis_addr, "127.0.0.1:6379");
    assert!(cfg.blacklist.is_empty());
    assert!(
        cfg.agents.is_empty(),
        "empty authorization matrix is accepted"
    );
}

#[test]
fn enforce_allowed_families_absent_defaults_to_false() {
    // MINIMAL carries no flag key — also proves deny_unknown_fields accepts it.
    let cfg = GatewayConfig::from_toml(MINIMAL).expect("minimal config must parse");
    assert!(!cfg.enforce_allowed_families, "flag defaults to false");
}

#[test]
fn rejects_unknown_top_level_key() {
    let toml = format!("{MINIMAL}\nnot_a_real_key = 1\n");
    let err = GatewayConfig::from_toml(&toml).unwrap_err();
    assert!(matches!(err, CoreError::Config(_)), "{err}");
}

#[test]
fn rejects_a_topic_with_path_characters() {
    let err = GatewayConfig::from_toml(
        "listen = \"127.0.0.1:8443\"\nbao_addr = \"https://127.0.0.1:8200\"\npostgres_addr = \"127.0.0.1:5432\"\nredis_addr = \"127.0.0.1:6379\"\nsigner_socket = \"/run/agentgate/signer.sock\"\nntfy_topic = \"agentgate/prod\"",
    )
    .unwrap_err();
    assert!(matches!(err, CoreError::Config(_)));
}

#[test]
fn accepts_a_valid_topic() {
    let cfg = GatewayConfig::from_toml(
        "listen = \"127.0.0.1:8443\"\nbao_addr = \"https://127.0.0.1:8200\"\npostgres_addr = \"127.0.0.1:5432\"\nredis_addr = \"127.0.0.1:6379\"\nsigner_socket = \"/run/agentgate/signer.sock\"\nntfy_topic = \"agentgate-alerts\"",
    )
    .expect("valid topic must parse");
    assert_eq!(cfg.ntfy_topic.as_deref(), Some("agentgate-alerts"));
}

#[test]
fn parses_full_config_with_matrix() {
    let toml = format!(
        r#"{MINIMAL}
blacklist = ["shutdown", "reboot", "kill"]

[[agents]]
name = "agent1"
public_key = "ssh-ed25519 AAAA_TEST agent1"
allowed_hosts = ["host1", "host2"]
allowed_families = ["docker restart"]
"#
    );
    let cfg = GatewayConfig::from_toml(&toml).expect("full config must parse");
    assert_eq!(cfg.blacklist, ["shutdown", "reboot", "kill"]);
    assert_eq!(cfg.agents.len(), 1);
    assert_eq!(cfg.agents[0].name, "agent1");
    assert_eq!(cfg.agents[0].allowed_hosts, ["host1", "host2"]);
}

#[test]
fn rejects_missing_required_address() {
    let err = GatewayConfig::from_toml("listen = \"x\"").unwrap_err();
    assert!(matches!(err, CoreError::Config(_)));
}

#[test]
fn creds_provider_defaults_to_openbao_with_10min_ttl() {
    let cfg = GatewayConfig::from_toml(MINIMAL).expect("minimal config must parse");
    assert_eq!(cfg.creds_provider, CredsProviderKind::OpenBao);
    assert_eq!(cfg.ssh_cert_ttl_secs, 600);
    assert_eq!(cfg.bao_ssh_sign_role, "ai-agent-role");
}

#[test]
fn operator_auth_defaults_to_operator_and_no_token_file() {
    let cfg = GatewayConfig::from_toml(MINIMAL).expect("minimal config must parse");
    assert_eq!(cfg.operator_name, "operator");
    assert_eq!(cfg.operator_token_file, None);
}

#[test]
fn parses_operator_auth_keys() {
    let toml = format!(
        "{MINIMAL}\noperator_name = \"alice\"\noperator_token_file = \"/etc/agentgate/operator.token\"\n"
    );
    let cfg = GatewayConfig::from_toml(&toml).expect("operator keys must parse");
    assert_eq!(cfg.operator_name, "alice");
    assert_eq!(
        cfg.operator_token_file.as_deref(),
        Some(std::path::Path::new("/etc/agentgate/operator.token"))
    );
}

#[test]
fn rejects_empty_or_blank_operator_name() {
    for value in ["", "   "] {
        let toml = format!("{MINIMAL}\noperator_name = \"{value}\"\n");
        let err = GatewayConfig::from_toml(&toml).unwrap_err();
        assert!(matches!(err, CoreError::Config(_)), "{err}");
        assert!(err.to_string().contains("operator_name"), "{err}");
    }
    let toml = format!("{MINIMAL}\noperator_name = \"  alice  \"\n");
    let cfg = GatewayConfig::from_toml(&toml).expect("trimmed operator_name parses");
    assert_eq!(cfg.operator_name, "alice");
}

#[test]
fn creds_provider_choice_is_one_config_line() {
    for (value, kind) in [
        ("openbao", CredsProviderKind::OpenBao),
        ("local", CredsProviderKind::Local),
        ("bitwarden", CredsProviderKind::Bitwarden),
        ("infisical", CredsProviderKind::Infisical),
    ] {
        let toml = format!("{MINIMAL}\ncreds_provider = \"{value}\"\n");
        let cfg = GatewayConfig::from_toml(&toml).expect("provider line must parse");
        assert_eq!(cfg.creds_provider, kind);
    }
}

#[test]
fn rejects_unknown_creds_provider() {
    let toml = format!("{MINIMAL}\ncreds_provider = \"vault\"\n");
    let err = GatewayConfig::from_toml(&toml).unwrap_err();
    assert!(matches!(err, CoreError::Config(_)));
}

#[test]
fn rejects_grant_ttl_zero() {
    let toml = format!("{MINIMAL}\ngrant_ttl_secs = 0\n");
    let err = GatewayConfig::from_toml(&toml).unwrap_err();
    assert!(matches!(err, CoreError::Config(_)), "{err}");
}

#[test]
fn rejects_grant_ttl_out_of_bound() {
    let toml = format!("{MINIMAL}\ngrant_ttl_secs = {}\n", SAFETY_TTL_SECS + 1);
    let err = GatewayConfig::from_toml(&toml).unwrap_err();
    assert!(matches!(err, CoreError::Config(_)), "{err}");
}

#[test]
fn accepts_grant_ttl_at_bound() {
    let toml = format!("{MINIMAL}\ngrant_ttl_secs = {SAFETY_TTL_SECS}\n");
    let cfg = GatewayConfig::from_toml(&toml).expect("bound grant ttl must parse");
    assert_eq!(cfg.grant_ttl_secs, SAFETY_TTL_SECS);
}

#[test]
fn rejects_request_ttl_zero() {
    let toml = format!("{MINIMAL}\nrequest_ttl_secs = 0\n");
    let err = GatewayConfig::from_toml(&toml).unwrap_err();
    assert!(matches!(err, CoreError::Config(_)), "{err}");
}

#[test]
fn rejects_request_ttl_out_of_bound() {
    let toml = format!("{MINIMAL}\nrequest_ttl_secs = {}\n", SAFETY_TTL_SECS + 1);
    let err = GatewayConfig::from_toml(&toml).unwrap_err();
    assert!(matches!(err, CoreError::Config(_)), "{err}");
}

#[test]
fn accepts_ttl_secs_at_one() {
    let toml = format!("{MINIMAL}\ngrant_ttl_secs = 1\nrequest_ttl_secs = 1\n");
    let cfg = GatewayConfig::from_toml(&toml).expect("ttl of 1 s must parse");
    assert_eq!(cfg.grant_ttl_secs, 1);
    assert_eq!(cfg.request_ttl_secs, 1);
}

#[test]
fn accepts_request_ttl_at_bound() {
    let toml = format!("{MINIMAL}\nrequest_ttl_secs = {SAFETY_TTL_SECS}\n");
    let cfg = GatewayConfig::from_toml(&toml).expect("bound ttl must parse");
    assert_eq!(cfg.request_ttl_secs, SAFETY_TTL_SECS);
}

#[test]
fn parses_pinned_hosts() {
    let toml = format!(
        r#"{MINIMAL}
[[hosts]]
host = "host1"
host_key = "ssh-ed25519 AAAA_TEST host1"

[[hosts]]
host = "host2:2222"
host_key = "ssh-ed25519 AAAA_TEST host2"
"#
    );
    let cfg = GatewayConfig::from_toml(&toml).expect("pinned hosts must parse");
    assert_eq!(cfg.hosts.len(), 2);
    assert_eq!(cfg.hosts[0].host, "host1");
    assert_eq!(cfg.hosts[0].host_key, "ssh-ed25519 AAAA_TEST host1");
    assert_eq!(cfg.hosts[1].host, "host2:2222");
}

#[test]
fn hosts_default_to_empty_for_old_toml() {
    let cfg = GatewayConfig::from_toml(MINIMAL).expect("old config must parse");
    assert!(cfg.hosts.is_empty());
}

#[test]
fn host_entry_requires_both_fields() {
    let toml = format!("{MINIMAL}\n[[hosts]]\nhost = \"host1\"\n");
    let err = GatewayConfig::from_toml(&toml).unwrap_err();
    assert!(matches!(err, CoreError::Config(_)), "{err}");
}

#[test]
fn parses_optional_store_passwords() {
    let toml = format!(
        "{MINIMAL}\npostgres_password = \"pg-secret\"\nredis_password = \"redis-secret\"\n"
    );
    let cfg = GatewayConfig::from_toml(&toml).expect("password keys must parse");
    assert_eq!(cfg.postgres_password.as_deref(), Some("pg-secret"));
    assert_eq!(cfg.redis_password.as_deref(), Some("redis-secret"));
    let cfg = GatewayConfig::from_toml(MINIMAL).expect("absent keys default to None");
    assert!(cfg.postgres_password.is_none());
    assert!(cfg.redis_password.is_none());
}

#[test]
fn url_helpers_encode_password_and_keep_credential_free_forms() {
    assert_eq!(
        postgres_url("10.0.10.5:5432", None),
        "postgres://agentgate@10.0.10.5:5432/agentgate"
    );
    assert_eq!(
        postgres_url("10.0.10.5:5432", Some("p@ss:w/rd")),
        "postgres://agentgate:p%40ss%3Aw%2Frd@10.0.10.5:5432/agentgate"
    );
    assert_eq!(redis_url("10.0.10.5:6379", None), "redis://10.0.10.5:6379");
    assert_eq!(
        redis_url("10.0.10.5:6379", Some("p@ss:w/rd")),
        "redis://:p%40ss%3Aw%2Frd@10.0.10.5:6379"
    );
    assert_eq!(
        redis_url("10.0.10.5:6379", Some("plain_AZ-09~")),
        "redis://:plain_AZ-09~@10.0.10.5:6379"
    );
}

#[test]
fn postgres_url_roundtrips_encoded_password() {
    let url = postgres_url("10.0.10.5:5432", Some("p@ss:w/rd"));
    let cfg: tokio_postgres::Config = url.parse().expect("encoded URL must parse");
    assert_eq!(cfg.get_password(), Some(b"p@ss:w/rd".as_slice()));
}

#[test]
fn allowed_operations_default_to_empty() {
    let cfg = GatewayConfig::from_toml(MINIMAL).expect("minimal config must parse");
    assert!(cfg.agents.is_empty());
    let toml = format!(
        r#"{MINIMAL}
[[agents]]
name = "agent1"
public_key = "ssh-ed25519 AAAA_TEST agent1"
allowed_hosts = ["host1"]
"#
    );
    let cfg = GatewayConfig::from_toml(&toml).expect("agent without operations must parse");
    assert!(cfg.agents[0].allowed_operations.is_empty());
}

#[test]
fn accepts_valid_allowed_operations() {
    let lines = [
        "restart docker nginx",
        "restart docker my_app-1.0",
        "restart systemctl cron.service",
        "restart systemctl foo@bar.service",
        "restart systemctl my-unit_1.service",
    ];
    for line in lines {
        let toml = format!(
            r#"{MINIMAL}
[[agents]]
name = "agent1"
public_key = "ssh-ed25519 AAAA_TEST agent1"
allowed_hosts = ["host1"]
allowed_operations = ["{line}"]
"#
        );
        let cfg = GatewayConfig::from_toml(&toml).unwrap_or_else(|e| panic!("{line}: {e}"));
        assert_eq!(cfg.agents[0].allowed_operations, [line]);
    }
}

#[test]
fn rejects_invalid_allowed_operations() {
    let lines = [
        "",
        "   ",
        "restart docker",
        "restart docker ",
        "restart docker nginx extra",
        "restart docker nginx;rm -rf /",
        "restart docker -bad",
        "restart docker foo/bar",
        "restart systemctl cron",
        "restart systemctl cron.service extra",
        "restart systemctl .service",
        "restart systemctl -H.service",
        "restart systemctl foo.service; id",
        "sudo restart docker nginx",
        "restart docker nginx\nreboot",
    ];
    for line in lines {
        let escaped = line.replace('\\', "\\\\").replace('\n', "\\n");
        let toml = format!(
            r#"{MINIMAL}
[[agents]]
name = "agent1"
public_key = "ssh-ed25519 AAAA_TEST agent1"
allowed_hosts = ["host1"]
allowed_operations = ["{escaped}"]
"#
        );
        let err = GatewayConfig::from_toml(&toml).unwrap_err();
        assert!(matches!(err, CoreError::Config(_)), "{line}: {err}");
        assert!(
            err.to_string().contains("allowed_operations"),
            "{line}: {err}"
        );
    }
}

#[test]
fn debug_redacts_store_passwords() {
    let cfg = GatewayConfig::from_toml(&format!(
        "{MINIMAL}\npostgres_password = \"pg-secret\"\nredis_password = \"redis-secret\"\n"
    ))
    .expect("password keys must parse");
    let dbg = format!("{cfg:?}");
    assert!(
        dbg.contains("postgres_password: Some(\"<redacted>\")"),
        "{dbg}"
    );
    assert!(
        dbg.contains("redis_password: Some(\"<redacted>\")"),
        "{dbg}"
    );
    assert!(
        !dbg.contains("pg-secret") && !dbg.contains("redis-secret"),
        "{dbg}"
    );
    assert!(dbg.contains("listen: \"127.0.0.1:8443\""), "{dbg}");
}
