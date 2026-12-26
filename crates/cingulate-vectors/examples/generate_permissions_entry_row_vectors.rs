#[path = "../tests/support/permissions_entry_row.rs"]
mod entry_row;
#[path = "../tests/support/permissions.rs"]
mod served_permissions;

#[path = "support/output.rs"]
mod output;

#[tokio::main]
async fn main() {
    output::permissions(
        entry_row::corpus(),
        entry_row::generate(),
        "entry row files",
    )
    .await;
}
