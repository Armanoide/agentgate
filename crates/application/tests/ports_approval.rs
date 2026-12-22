use application::ports::ApprovalStore;
use domain::model::{ApprovalRequest, Level};
use domain::request::REQUEST_TTL;
use memory::MemoryApprovalStore;
use std::time::Duration;

fn approval_request(family: &str) -> ApprovalRequest {
    ApprovalRequest {
        id: None,
        agent: "agent1".into(),
        target_host: "host1".into(),
        family: family.into(),
        level: Level::LDanger,
        command_raw: format!("{family} nginx"),
        host_key: "".into(),
        created_at: None,
    }
}

#[tokio::test]
async fn memory_approval_store_rejects_duplicate_scope() {
    let store = MemoryApprovalStore::default();
    let request = approval_request("docker restart");

    assert!(store.create(&request, REQUEST_TTL).await.unwrap());
    assert!(!store.create(&request, REQUEST_TTL).await.unwrap());
    // a different scope is not blocked
    let other = approval_request("systemctl restart");
    assert!(store.create(&other, REQUEST_TTL).await.unwrap());
    assert_eq!(store.requests().len(), 2);
}

#[tokio::test]
async fn memory_approval_store_expires_after_ttl() {
    let store = MemoryApprovalStore::default();
    let request = approval_request("docker restart");

    assert!(store
        .create(&request, Duration::from_millis(100))
        .await
        .unwrap());
    // core's dev-deps do not enable tokio's "time" feature
    std::thread::sleep(Duration::from_millis(150));
    assert!(store.requests().is_empty(), "expired request is not live");
    // NX parity: the lapsed request still occupies the key (safety window),
    // so re-create refuses instead of overwriting it
    assert!(!store.create(&request, REQUEST_TTL).await.unwrap());
}

#[tokio::test]
async fn memory_approval_store_get_reports_expiry_without_pruning() {
    let clock = std::sync::Arc::new(memory::MemoryClock::default());
    let store = MemoryApprovalStore::with_clock(clock.clone());
    let request = approval_request("docker restart");
    store.create(&request, REQUEST_TTL).await.unwrap();

    let (fetched, expired) = store
        .get("agent1", "docker restart", "host1")
        .await
        .unwrap()
        .expect("request must read back");
    assert_eq!(fetched.family, "docker restart");
    assert!(!expired, "fresh request is not expired");

    clock.advance(Duration::from_secs(301));
    let (fetched, expired) = store
        .get("agent1", "docker restart", "host1")
        .await
        .unwrap()
        .expect("request must read back");
    assert_eq!(fetched.family, "docker restart");
    assert!(expired, "the window has lapsed — the caller sees it");
    // the stale entry stays visible — read neither prunes nor deletes it
    assert_eq!(store.requests().len(), 0, "only live requests are listed");
}

#[tokio::test]
async fn memory_approval_store_requests_returns_only_live_ones() {
    let store = MemoryApprovalStore::default();
    let live = approval_request("docker restart");
    store.create(&live, REQUEST_TTL).await.unwrap();
    let short = approval_request("systemctl restart");
    store
        .create(&short, Duration::from_millis(100))
        .await
        .unwrap();

    std::thread::sleep(Duration::from_millis(150));
    let requests = store.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].family, "docker restart");
}

#[tokio::test]
async fn memory_approval_store_mapping_resolves_and_closes() {
    let store = MemoryApprovalStore::default();

    assert_eq!(store.mapping_get("a7f2-9c3d").await.unwrap(), None);
    assert!(
        store
            .mapping_create("a7f2-9c3d", "agent1", "docker restart", "host1")
            .await
            .unwrap(),
        "first insert must succeed"
    );
    assert!(
        !store
            .mapping_create("a7f2-9c3d", "agent2", "cat", "host2")
            .await
            .unwrap(),
        "a colliding id is refused, never overwritten"
    );
    assert_eq!(
        store.mapping_get("a7f2-9c3d").await.unwrap(),
        Some(("agent1".into(), "docker restart".into(), "host1".into()))
    );

    store.mapping_delete("a7f2-9c3d").await.unwrap();
    assert_eq!(store.mapping_get("a7f2-9c3d").await.unwrap(), None);
    store.mapping_delete("a7f2-9c3d").await.unwrap();
    assert!(
        store.mapping_delete("ghost-id").await.is_ok(),
        "delete is idempotent"
    );
}
