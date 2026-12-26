#[path = "../tests/support/permissions.rs"]
mod served_permissions;
#[path = "../tests/support/permissions_went_back.rs"]
mod went_back;

#[path = "support/output.rs"]
mod output;

#[tokio::main]
async fn main() {
    output::permissions(
        went_back::corpus(),
        went_back::generate(),
        "went-back permissions vector files",
    )
    .await;
}
