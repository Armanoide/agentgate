//! The real clap surface for approve/deny: one positional is the request id
//! — the legacy 3-positional scope form is dropped and is a usage error.
//! Executed ungated so plain `cargo test` proves the grammar, not just the
//! sandbox-gated integration file.

use std::process::Command;

use clap::Parser;
use cli::{Cli, Commands};

fn parse(cmd: &[&str]) -> Commands {
    Cli::try_parse_from(cmd)
        .expect("clap must accept the real grammar")
        .command
        .expect("a subcommand")
}

#[test]
fn approve_takes_exactly_one_positional_id() {
    let Commands::Approve { id, config } = parse(&["agentgate", "approve", "a7f2-9c3d"]) else {
        panic!("expected approve");
    };
    assert_eq!(id, "a7f2-9c3d");
    assert_eq!(config, None);
}

#[test]
fn deny_takes_one_id_and_a_reason() {
    let Commands::Deny { id, reason, config } =
        parse(&["agentgate", "deny", "a7f2-9c3d", "--reason", "not now"])
    else {
        panic!("expected deny");
    };
    assert_eq!(id, "a7f2-9c3d");
    assert_eq!(reason, "not now");
    assert_eq!(config, None);
}

#[test]
fn legacy_three_positional_is_now_a_usage_error() {
    let bin = env!("CARGO_BIN_EXE_agentgate");
    let cases: Vec<Vec<&str>> = vec![
        vec!["approve"],
        vec!["approve", "agent1", "docker restart", "host1"],
        vec!["approve", "a7f2-9c3d", "extra"],
        vec!["deny"],
        vec!["deny", "a7f2-9c3d"], // missing --reason
        vec!["deny", "agent1", "docker restart", "host1", "--reason", "x"],
    ];
    for case in cases {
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
fn empty_id_and_empty_reason_are_usage_errors_before_any_network() {
    let bin = env!("CARGO_BIN_EXE_agentgate");
    let out = Command::new(bin)
        .args(["approve", ""])
        .env("USER", "tester")
        .output()
        .expect("binary must run");
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("request id"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = Command::new(bin)
        .args(["deny", "a7f2-9c3d", "--reason", "  "])
        .env("USER", "tester")
        .output()
        .expect("binary must run");
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--reason"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn missing_operator_token_file_is_a_usage_error_before_any_network() {
    let bin = env!("CARGO_BIN_EXE_agentgate");
    let out = Command::new(bin)
        .args(["approve", "a7f2-9c3d"])
        .env("USER", "tester")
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
