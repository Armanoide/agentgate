//! The real clap surface for approve/deny: 1 positional = request id,
//! 3 = legacy scope. Executed ungated so plain `cargo test` proves the
//! grammar, not just the sandbox-gated integration file.

use std::process::Command;
use std::time::Duration;

use clap::Parser;
use cli::{resolve_scope, run_approve, run_deny, ApproveArgs, Cli, Commands, DenyArgs};
use engine::model::{ApprovalRequest, DecisionOutcome, Level};
use engine::ports::{ApprovalStore, GrantStore};
use fakes::{FakeApprovalStore, FakeGrantStore, FakeLogStore};

fn parse(cmd: &[&str]) -> Commands {
    Cli::try_parse_from(cmd)
        .expect("clap must accept the real grammar")
        .command
}

fn request(id: Option<&str>) -> ApprovalRequest {
    ApprovalRequest {
        id: id.map(str::to_string),
        agent: "harnessA".into(),
        target_host: "machineA".into(),
        family: "docker restart".into(),
        level: Level::L3,
        command_raw: "docker restart nginx".into(),
        host_key: "".into(),
    }
}

#[tokio::test]
async fn approve_by_id_parses_then_grants_the_resolved_scope() {
    let Commands::Approve { targets, .. } = parse(&["agentgate", "approve", "a7f2-9c3d"]) else {
        panic!("expected approve");
    };
    assert_eq!(targets, ["a7f2-9c3d"]);

    let approvals = FakeApprovalStore::default();
    let grants = FakeGrantStore::default();
    let logs = FakeLogStore::default();
    approvals
        .create(&request(Some("a7f2-9c3d")), Duration::from_secs(300))
        .await
        .expect("create");
    approvals
        .mapping_create("a7f2-9c3d", "harnessA", "docker restart", "machineA")
        .await
        .expect("mapping");

    let (id, agent, family, host) = resolve_scope(&approvals, "approve", &targets)
        .await
        .expect("parsed id resolves to its scope");
    assert_eq!(id.as_deref(), Some("a7f2-9c3d"), "the id form");
    let args = ApproveArgs {
        agent: agent.clone(),
        family: family.clone(),
        host: host.clone(),
    };
    run_approve(&approvals, &grants, &logs, &args, "", "operatorA")
        .await
        .expect("approve runs on the parsed targets");

    assert!(
        grants
            .check(&agent, &family, &host)
            .await
            .unwrap()
            .is_some(),
        "grant placed on the parsed scope"
    );
    assert_eq!(
        approvals.mapping_get("a7f2-9c3d").await.unwrap(),
        None,
        "the id is dead after the approval"
    );
}

#[tokio::test]
async fn legacy_three_positional_approve_and_deny_parse_then_run() {
    let Commands::Approve { targets, .. } = parse(&[
        "agentgate",
        "approve",
        "harnessA",
        "docker restart",
        "machineA",
    ]) else {
        panic!("expected approve");
    };
    assert_eq!(targets, ["harnessA", "docker restart", "machineA"]);

    let approvals = FakeApprovalStore::default();
    let grants = FakeGrantStore::default();
    let logs = FakeLogStore::default();

    // legacy request without an id — resolves only by exact scope
    approvals
        .create(&request(None), Duration::from_secs(300))
        .await
        .expect("create");
    let (id, agent, family, host) = resolve_scope(&approvals, "approve", &targets)
        .await
        .expect("legacy scope passes through");
    assert_eq!(id, None, "the legacy form carries no id");
    let args = ApproveArgs {
        agent: agent.clone(),
        family: family.clone(),
        host: host.clone(),
    };
    run_approve(&approvals, &grants, &logs, &args, "", "operatorA")
        .await
        .expect("legacy approve runs");
    assert!(grants
        .check(&agent, &family, &host)
        .await
        .unwrap()
        .is_some());

    let Commands::Deny {
        targets, reason, ..
    } = parse(&[
        "agentgate",
        "deny",
        "harnessA",
        "docker restart",
        "machineA",
        "--reason",
        "not now",
    ])
    else {
        panic!("expected deny");
    };
    assert_eq!(targets, ["harnessA", "docker restart", "machineA"]);
    assert_eq!(reason, "not now");

    approvals
        .create(&request(None), Duration::from_secs(300))
        .await
        .expect("create");
    let (_id, agent, family, host) = resolve_scope(&approvals, "deny", &targets)
        .await
        .expect("legacy deny scope");
    let args = DenyArgs {
        agent,
        family,
        host,
        reason,
    };
    run_deny(&approvals, &logs, &args, "", "operatorA")
        .await
        .expect("legacy deny runs");
    let decisions = logs.decisions();
    assert_eq!(
        decisions.len(),
        2,
        "the approve and the deny are both journaled"
    );
    assert_eq!(decisions[1].outcome, DecisionOutcome::Denied);
}

#[test]
fn wrong_arity_is_rejected_by_clap_with_exit_two() {
    // parse failure exits before config or store access — nothing can execute.
    // 2 positionals is valid clap grammar (num_args 1..=3) and falls to the
    // resolve_scope backstop — covered at lib level, not here.
    let bin = env!("CARGO_BIN_EXE_agentgate");
    let cases: Vec<Vec<&str>> = vec![
        vec!["approve"],
        vec!["approve", "harnessA", "docker restart", "machineA", "extra"],
        vec!["deny"],
        vec!["deny", "a7f2-9c3d"], // missing --reason
        vec![
            "deny",
            "harnessA",
            "docker restart",
            "machineA",
            "extra",
            "--reason",
            "x",
        ],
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
