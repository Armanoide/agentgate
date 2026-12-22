use application::ports::GrantStore;
use domain::model::Grant;
use memory::MemoryGrantStore;
use std::time::Duration;

#[tokio::test]
async fn memory_grant_store_put_then_check_returns_remaining_ttl() {
    let store = MemoryGrantStore::default();
    let grant = Grant {
        agent: "agent1".into(),
        family: "docker restart".into(),
        target_host: "host1".into(),
    };

    assert!(store
        .check("agent1", "docker restart", "host1")
        .await
        .unwrap()
        .is_none());

    store.put(&grant, Duration::from_secs(7200)).await.unwrap();
    let remaining = store
        .check("agent1", "docker restart", "host1")
        .await
        .unwrap();
    assert!(remaining.is_some_and(|t| t > Duration::from_secs(7100)));

    // Other scopes are not covered.
    assert!(store
        .check("agent2", "docker restart", "host1")
        .await
        .unwrap()
        .is_none());
    assert!(store
        .check("agent1", "systemctl restart", "host1")
        .await
        .unwrap()
        .is_none());
    assert!(store
        .check("agent1", "docker restart", "host2")
        .await
        .unwrap()
        .is_none());
}

/// Re-put on the same scope replaces the TTL — including with a shorter one,
/// which is what proves the last write wins rather than the longest.
#[tokio::test]
async fn memory_grant_store_re_put_overrides_previous_ttl() {
    let store = MemoryGrantStore::default();
    let grant = Grant {
        agent: "agent1".into(),
        family: "docker restart".into(),
        target_host: "host1".into(),
    };

    store.put(&grant, Duration::from_secs(7200)).await.unwrap();
    store.put(&grant, Duration::from_millis(100)).await.unwrap();

    // The short TTL wins: the scope expires on the short one.
    // std::thread::sleep — core's dev-deps do not enable tokio's "time" feature.
    std::thread::sleep(Duration::from_millis(150));
    assert!(store
        .check("agent1", "docker restart", "host1")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn memory_grant_store_expires_after_ttl() {
    let store = MemoryGrantStore::default();
    let grant = Grant {
        agent: "agent2".into(),
        family: "systemctl restart".into(),
        target_host: "host2".into(),
    };

    store.put(&grant, Duration::from_millis(100)).await.unwrap();
    assert!(store
        .check("agent2", "systemctl restart", "host2")
        .await
        .unwrap()
        .is_some());

    std::thread::sleep(Duration::from_millis(150));
    assert!(store
        .check("agent2", "systemctl restart", "host2")
        .await
        .unwrap()
        .is_none());
}
