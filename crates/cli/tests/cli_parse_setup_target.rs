//! The real clap surface for `target install`.

use std::process::Command;

use clap::Parser;
use cli::{Cli, Commands, TargetAction};

fn parse(cmd: &[&str]) -> Commands {
    Cli::try_parse_from(cmd)
        .expect("clap must accept the real grammar")
        .command
        .expect("a subcommand")
}

#[test]
fn target_install_defaults_and_accepts_force() {
    let Commands::Target {
        action: TargetAction::Install { force },
    } = parse(&["agentgate", "target", "install"])
    else {
        panic!("expected target install");
    };
    assert!(!force);

    let Commands::Target {
        action: TargetAction::Install { force },
    } = parse(&["agentgate", "target", "install", "--force"])
    else {
        panic!("expected target install");
    };
    assert!(force);
}

#[test]
fn target_requires_install_subcommand() {
    let bin = env!("CARGO_BIN_EXE_agentgate");
    let out = Command::new(bin)
        .args(["target"])
        .output()
        .expect("binary must run");
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("Usage"));
}
