//! The real binary's `--version` surface: `-V`/`--V`/`--version` answer with the
//! commit and build time, `--verbose` adds what the subcommand would target.
//! Ungated — plain `cargo test` proves it without a sandbox.

use std::process::Command;

fn run(args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_agentgate"))
        .args(args)
        .output()
        .expect("binary must run");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

#[test]
fn version_flag_prints_commit_and_build_time_and_exits_zero() {
    for flag in ["-V", "--V", "--version"] {
        let (code, stdout, stderr) = run(&[flag]);
        assert_eq!(code, Some(0), "{flag} stderr: {stderr}");
        let line = stdout.trim_end();
        let head = format!("agentgate {} (commit ", env!("CARGO_PKG_VERSION"));
        assert!(line.starts_with(&head), "{line}");
        assert!(line.contains(", built "), "{line}");
        let commit = line
            .split("commit ")
            .nth(1)
            .unwrap()
            .split(' ')
            .next()
            .unwrap();
        // these tests run from a git checkout — the stamp must be real, not "unknown"
        assert_ne!(commit, "unknown", "{line}");
    }
}

#[test]
fn verbose_version_adds_the_resolved_config_without_serving() {
    let (code, stdout, stderr) = run(&[
        "--verbose",
        "--version",
        "serve",
        "--config",
        "/tmp/gw.toml",
    ]);
    assert_eq!(code, Some(0), "stderr: {stderr}");
    assert!(stdout.contains("\nconfig: /tmp/gw.toml"), "{stdout}");
}

#[test]
fn bare_invocation_is_still_a_usage_error() {
    let (code, _stdout, stderr) = run(&[]);
    assert_eq!(code, Some(2));
    assert!(stderr.contains("Usage"), "stderr: {stderr}");
}
