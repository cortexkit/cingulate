#[path = "support/permissions_fleet.rs"]
mod fleet;
#[path = "support/permissions.rs"]
mod served_permissions;

#[tokio::test]
async fn fleet_permissions_handler_matches_served_vectors() {
    for (name, actual) in fleet::served_cases().await {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
            "../../test-vectors/permissions-fleet-v1/{name}.json"
        ));
        let bytes = std::fs::read(path).unwrap_or_else(|error| panic!("{name}: {error}"));
        let expected: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(actual, expected, "{name}");
    }
}

#[tokio::test]
async fn fleet_status_batches_and_drops_only_malformed_metadata() {
    fleet::assert_batching_and_malformed_rows().await;
}

#[tokio::test]
async fn replacement_after_preflight_does_not_revoke_after_confirmation() {
    fleet::assert_replacement_during_confirmation().await;
}

#[tokio::test]
async fn replacement_drops_completed_removal_before_retention_expires() {
    fleet::assert_replacement_drops_completed_removal().await;
}

#[tokio::test]
async fn fleet_local_marker_uses_only_the_daemon_hello_machine() {
    fleet::assert_local_marker_comes_from_hello().await;
}
