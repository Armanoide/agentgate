mod harness;
use axum::http::StatusCode;
use fixtures::{keypair, sign};
use harness::prod_like::{
    boot, config_for, now_secs, post_command, raw_query, real_state, request_body, wait_for_socket,
    SandboxGuard, SERIAL,
};

#[tokio::test]
#[ignore = "sandbox test — run with --include-ignored (needs Docker)"]
async fn lsafe_passthrough_through_the_real_router() {
    let _serial = SERIAL.lock().await;
    let mut guards: Vec<SandboxGuard> = Vec::new();
    let (stack, signer) = boot(&mut guards).await;
    // the signer is wired but never called on the LSafe path — proving its bind
    // means the stack is the one the gateway boots, not a test-local fake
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
        &["df"],
    );
    let state = real_state(config).await;

    let body = request_body("df", &target, now_secs());
    let signature = sign(&pair.key, body.as_bytes());
    let (status, json) = post_command(&state, &body, &signature).await;

    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["statut"], "executed", "{json}");
    assert_eq!(json["code_retour"], 0, "{json}");
    assert!(
        json["sortie"]
            .as_str()
            .is_some_and(|sortie| !sortie.is_empty()),
        "sortie must be non-empty: {json}"
    );

    let rows = raw_query(&stack.pg_addr, "SELECT status, agent FROM commands").await;
    assert!(
        rows.iter().any(|row| {
            row.get::<_, String>(0) == "executed" && row.get::<_, String>(1) == "agent1"
        }),
        "an executed row for agent1 must be journaled: {rows:?}"
    );
}
