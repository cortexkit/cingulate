#[path = "support/permissions_entry_row.rs"]
mod entry_row;
#[path = "support/permissions.rs"]
mod served_permissions;

#[tokio::test]
async fn served_entry_row_vectors_match_handler() {
    for (name, bytes) in entry_row::generate().await {
        assert_eq!(
            std::fs::read(entry_row::corpus().join(name)).unwrap(),
            bytes,
            "{name}"
        );
    }
}
