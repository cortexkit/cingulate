use crate::entry_row;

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
