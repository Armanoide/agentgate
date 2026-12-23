mod harness;
use axum::http::StatusCode;
use domain::grant::DEFAULT_GRANT_TTL;
use domain::hash_chain::GENESIS_HASH;
use domain::model::{Grant, Level};
use fixtures::{keypair, sign};
use harness::prod_like::{
    boot, config_for, now_secs, post_command, raw_query, real_state, request_body, wait_for_socket,
    SandboxGuard, SERIAL,
};
use stores::{build_approval_store, build_grant_store};

#[tokio::test]
#[ignore = "sandbox test — run with --include-ignored (needs Docker)"]
async fn ldanger_full_cycle_through_the_real_stack() {
    let _serial = SERIAL.lock().await;
    let mut guards: Vec<SandboxGuard> = Vec::new();
    let (stack, signer) = boot(&mut guards).await;
    wait_for_socket(&signer.socket).await;

    let target = stack.target.clone();
    let pair = keypair();
    let config = config_for(
        &stack.bao_addr,
        &stack.pg_addr,
        &stack.redis_addr,
        &signer.socket,
        &stack,
        &pair.public,
        &["docker restart"],
    );
    let state = real_state(config.clone()).await;

    let body = request_body("docker restart nginx", &target, now_secs());
    let signature = sign(&pair.key, body.as_bytes());

    // 1. no grant — the gateway pends and the request becomes visible
    let (status, json) = post_command(&state, &body, &signature).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["statut"], "pending", "{json}");
    assert_eq!(json["code_retour"], 7, "{json}");

    let approvals = build_approval_store(&config).expect("approval store builds");
    let (request, expired) = approvals
        .get("agent1", "docker restart", &target)
        .await
        .expect("approval store read")
        .expect("a pending request must be visible");
    assert_eq!(request.agent, "agent1");
    assert_eq!(request.family, "docker restart");
    assert_eq!(request.target_host, target);
    assert_eq!(request.level, Level::LDanger);
    assert_eq!(request.command_raw, "docker restart nginx");
    assert!(!expired, "the request is fresh");

    // Approve by placing the grant through the gateway's own Redis grant
    // store — exactly what the CLI's run_approve does (same configured default
    // TTL). The CLI is not invoked here; the grant is what the gateway re-reads
    // on resubmission.
    let grants = build_grant_store(&config).expect("grant store builds");
    grants
        .put(
            &Grant {
                agent: "agent1".into(),
                family: "docker restart".into(),
                target_host: target.clone(),
            },
            DEFAULT_GRANT_TTL,
        )
        .await
        .expect("grant put");

    // 3. resubmit — real signer round trip, real OpenBao creds, real SSH target
    let (status, json) = post_command(&state, &body, &signature).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["statut"], "executed", "{json}");
    // alpine sshd has no docker: sortie is the real non-empty output, not exit 0
    assert!(
        json["sortie"]
            .as_str()
            .is_some_and(|sortie| !sortie.is_empty()),
        "sortie must be non-empty: {json}"
    );

    // Postgres: the pending + executed rows. Honest check — the gateway writes
    // decision_id = NULL on every command row (command flow append_record hardcodes it),
    // so an executed row can never carry the auto_grant decision's id — the FK
    // exists but nothing links it. What is asserted is the honest fact: both rows
    // land in the journal, and a matching auto_grant decision row does too.
    // Hash-chain re-verification is covered by logs_postgres_store.rs and
    // logs_postgres_chain.rs — this only proves linkage shape, not a full re-verify.
    let rows = raw_query(
        &stack.pg_addr,
        "SELECT status, prev_hash, hash FROM commands",
    )
    .await;
    assert!(
        rows.len() >= 2,
        "pending + executed rows must be journaled: {rows:?}"
    );
    assert!(
        rows.iter().any(|row| row.get::<_, String>(0) == "pending"),
        "the pending row must be journaled"
    );
    assert!(
        rows.iter().any(|row| row.get::<_, String>(0) == "executed"),
        "the executed row must be journaled"
    );
    let hashes: Vec<String> = rows.iter().map(|row| row.get::<_, String>(2)).collect();
    let genesis_count = rows
        .iter()
        .filter(|row| row.get::<_, String>(1) == GENESIS_HASH)
        .count();
    assert_eq!(genesis_count, 1, "exactly one row chains the genesis");
    for row in &rows {
        let prev_hash = row.get::<_, String>(1);
        let hash = row.get::<_, String>(2);
        assert!(!hash.is_empty(), "every row carries a non-empty hash");
        assert!(
            prev_hash == GENESIS_HASH || hashes.contains(&prev_hash),
            "prev_hash must link back to a row in the table"
        );
    }

    let decisions = raw_query(&stack.pg_addr, "SELECT outcome, agent FROM decisions").await;
    assert!(
        decisions.iter().any(|row| {
            row.get::<_, String>(0) == "auto_grant" && row.get::<_, String>(1) == "agent1"
        }),
        "an auto_grant decision row for agent1 must be journaled: {decisions:?}"
    );
}
