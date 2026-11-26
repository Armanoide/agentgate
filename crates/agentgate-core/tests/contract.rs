//! Shared-contract invariants: the semantic exit codes the agent sees, the
//! wire strings of the log enums, and config parsing failures.

use agentgate_core::config::GatewayConfig;
use agentgate_core::error::CoreError;
use agentgate_core::model::{CommandStatus, DecisionOutcome, ExitCode};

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

#[test]
fn log_enum_wire_strings_are_pinned() {
    // These strings land in Postgres; renaming a variant must not silently
    // change the stored value.
    let status = [
        (CommandStatus::Executed, "executed"),
        (CommandStatus::Denied, "denied"),
        (CommandStatus::Pending, "pending"),
        (CommandStatus::OutOfAllowlist, "out_of_allowlist"),
    ];
    for (value, wire) in status {
        assert_eq!(
            serde_json::to_string(&value).unwrap(),
            format!("\"{wire}\"")
        );
    }
    let outcome = [
        (DecisionOutcome::Approved, "approved"),
        (DecisionOutcome::Denied, "denied"),
        (DecisionOutcome::AutoGrant, "auto_grant"),
        (DecisionOutcome::Expired, "expired"),
    ];
    for (value, wire) in outcome {
        assert_eq!(
            serde_json::to_string(&value).unwrap(),
            format!("\"{wire}\"")
        );
    }
}
