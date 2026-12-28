#[path = "../tests/support/permissions_linked_rows.rs"]
mod linked_rows;
#[path = "support/output.rs"]
mod output;
#[path = "../tests/support/permissions.rs"]
mod served_permissions;

#[tokio::main]
async fn main() {
    output::permissions(
        linked_rows::corpus(),
        linked_rows::generate(),
        "linked permission row vector files",
    )
    .await;
}
