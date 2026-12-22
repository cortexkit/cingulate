#[path = "support/permissions_deny_revoke.rs"]
mod deny_revoke;
#[path = "support/permissions_last_read.rs"]
mod last_read;
#[path = "support/permissions.rs"]
mod served_permissions;

#[tokio::test]
async fn last_read_samples_replay_byte_for_byte() {
    let root = last_read::corpus();
    for (name, bytes) in last_read::generate().await {
        assert_eq!(std::fs::read(root.join(name)).unwrap(), bytes, "{name}");
    }
}

#[tokio::test]
async fn ready_but_unreadable_holder_gets_only_a_durable_revoke() {
    last_read::assert_ready_but_unreadable_revoke_is_only_queued().await;
}
