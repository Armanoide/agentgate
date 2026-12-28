// Build stamp for `agentgate --version` — git metadata is gone at runtime.

use std::process::Command;

fn stamp(cmd: &str, args: &[&str]) -> String {
    Command::new(cmd)
        .args(args)
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // VERSION at the workspace root is the single source of the release tag.
    println!("cargo:rerun-if-changed=../../VERSION");
    let version = std::fs::read_to_string("../../VERSION")
        .expect("read ../../VERSION — the release tag lives there");
    let version = version.trim();
    if version.is_empty() {
        panic!("../../VERSION is empty — put the release tag (e.g. v0.1.0) in it");
    }
    let release_tag = if version.starts_with('v') {
        version.to_string()
    } else {
        format!("v{version}")
    };
    println!("cargo:rustc-env=AGENTGATE_RELEASE_TAG={release_tag}");
    println!(
        "cargo:rustc-env=AGENTGATE_IMAGE_TAG={}",
        release_tag.trim_start_matches('v')
    );
    // .git lives at the workspace root, not in this package; a build without
    // git (tarball, docker context) keeps the stamp "unknown". Paths are
    // package-relative (crates/cli), and a worktree reports its own git dir.
    let git_dir = stamp("git", &["rev-parse", "--git-dir"]);
    if git_dir != "unknown" {
        println!("cargo:rerun-if-changed={git_dir}/HEAD");
        // a commit on the same branch moves the ref file, not HEAD; --git-path
        // resolves it in a linked worktree too (refs live in the common dir)
        let head = std::fs::read_to_string(format!("{git_dir}/HEAD")).unwrap_or_default();
        if let Some(reference) = head.strip_prefix("ref:").map(str::trim) {
            let path = stamp("git", &["rev-parse", "--git-path", reference]);
            if path != "unknown" {
                println!("cargo:rerun-if-changed={path}");
            }
        }
    }
    println!(
        "cargo:rustc-env=AGENTGATE_COMMIT={}",
        stamp("git", &["rev-parse", "--short", "HEAD"])
    );
    println!(
        "cargo:rustc-env=AGENTGATE_BUILD_TS={}",
        stamp("date", &["-u", "+%Y-%m-%dT%H:%M:%S%z"])
    );
}
