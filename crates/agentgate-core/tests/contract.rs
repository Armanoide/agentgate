//! Shared-contract invariants (ticket 01): the semantic exit codes the agent
//! sees, and config parsing failures surfacing as `CoreError::Config`.

use agentgate_core::config::GatewayConfig;
use agentgate_core::error::CoreError;
use agentgate_core::model::ExitCode;

#[test]
fn exit_codes_carry_their_semantic_numbers() {
    let cases = [
        (ExitCode::Ok, 0),
        (ExitCode::Refused, 6),
        (ExitCode::ApprovalRequired, 7),
        (ExitCode::SshError, 9),
    ];
    for (code, expected) in cases {
        assert_eq!(code.code(), expected, "{code:?} must map to {expected}");
    }
}

const VALID: &str = r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
"#;

#[test]
fn malformed_toml_is_rejected_as_config_error() {
    let cases: Vec<(&str, String)> = vec![
        ("bare text", "listen = ".into()),
        ("unclosed string", "listen = \"127.0.0.1:8443".into()),
        (
            "wrong type for listen",
            VALID.replace("listen = \"127.0.0.1:8443\"", "listen = 8443"),
        ),
        (
            "duplicate key",
            format!("{VALID}redis_addr = \"127.0.0.1:6380\"\n"),
        ),
        (
            "broken agent table",
            format!("{VALID}[[agents\nname = \"opencode\"\n"),
        ),
    ];

    for (name, text) in cases {
        let err = match GatewayConfig::from_toml(&text) {
            Ok(_) => panic!("case {name}: malformed config must not parse"),
            Err(err) => err,
        };
        assert!(
            matches!(err, CoreError::Config(_)),
            "case {name}: expected CoreError::Config, got {err:?}"
        );
    }
}
