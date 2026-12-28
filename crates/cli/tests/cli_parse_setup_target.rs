//! The real clap surface for `setup` and `target install`.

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
fn setup_defaults_dir_force_and_image_tag() {
    let Commands::Setup {
        dir,
        force,
        image_tag,
    } = parse(&["agentgate", "setup"])
    else {
        panic!("expected setup");
    };
    assert_eq!(dir, ".");
    assert!(!force);
    assert_eq!(image_tag, env!("AGENTGATE_IMAGE_TAG"));
}

#[test]
fn setup_accepts_dir_force_and_image_tag_overrides() {
    let Commands::Setup {
        dir,
        force,
        image_tag,
    } = parse(&[
        "agentgate",
        "setup",
        "--dir",
        "/tmp/prod",
        "--force",
        "--image-tag",
        "next-tag",
    ])
    else {
        panic!("expected setup");
    };
    assert_eq!(dir, "/tmp/prod");
    assert!(force);
    assert_eq!(image_tag, "next-tag");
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
