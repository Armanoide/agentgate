//! The real clap surface for `policy show|apply`.

use std::process::Command;

use clap::Parser;
use cli::{Cli, Commands, PolicyAction};

fn parse(cmd: &[&str]) -> PolicyAction {
    let Commands::Policy { action } = Cli::try_parse_from(cmd)
        .expect("clap must accept the real grammar")
        .command
        .expect("a subcommand")
    else {
        panic!("expected policy");
    };
    action
}

#[test]
fn policy_show_takes_host_and_optional_gateway_flags() {
    let PolicyAction::Show {
        host,
        gateway,
        gateway_ca,
    } = parse(&[
        "agentgate",
        "policy",
        "show",
        "--host",
        "host1",
        "--gateway",
        "https://gw.test:8443",
        "--gateway-ca",
        "/etc/ca.pem",
    ])
    else {
        panic!("expected show");
    };
    assert_eq!(host, "host1");
    assert_eq!(gateway.as_deref(), Some("https://gw.test:8443"));
    assert_eq!(gateway_ca.as_deref(), Some("/etc/ca.pem"));
}

#[test]
fn policy_apply_defaults_file_and_accepts_override() {
    let PolicyAction::Apply {
        host,
        gateway,
        gateway_ca,
        file,
    } = parse(&["agentgate", "policy", "apply", "--host", "host1"])
    else {
        panic!("expected apply");
    };
    assert_eq!(host, "host1");
    assert_eq!(gateway, None);
    assert_eq!(gateway_ca, None);
    assert_eq!(file, "/etc/agentgate/policy.conf");

    let PolicyAction::Apply { file, .. } = parse(&[
        "agentgate",
        "policy",
        "apply",
        "--host",
        "host1",
        "--file",
        "/tmp/policy.conf",
    ]) else {
        panic!("expected apply");
    };
    assert_eq!(file, "/tmp/policy.conf");
}

#[test]
fn policy_requires_host_and_subcommand() {
    let bin = env!("CARGO_BIN_EXE_agentgate");
    for case in [
        vec!["policy"],
        vec!["policy", "show"],
        vec!["policy", "apply"],
    ] {
        let out = Command::new(bin)
            .args(&case)
            .output()
            .expect("binary must run");
        assert_eq!(
            out.status.code(),
            Some(2),
            "`agentgate {case:?}` must be a usage error, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("Usage"),
            "`agentgate {case:?}` must print usage"
        );
    }
}

#[test]
fn missing_operator_token_file_is_a_usage_error_before_any_network() {
    let bin = env!("CARGO_BIN_EXE_agentgate");
    let out = Command::new(bin)
        .args(["policy", "show", "--host", "host1"])
        .env_remove("AGENTGATE_OPERATOR_TOKEN_FILE")
        .output()
        .expect("binary must run");
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("AGENTGATE_OPERATOR_TOKEN_FILE"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
