#[path = "../tests/support/permissions_deny_revoke.rs"]
mod deny_revoke;
#[path = "../tests/support/permissions_last_read.rs"]
mod last_read;
#[path = "../tests/support/permissions.rs"]
mod served_permissions;

#[path = "support/output.rs"]
mod output;

#[tokio::main]
async fn main() {
    output::permissions(
        last_read::corpus(),
        last_read::generate(),
        "last-read permissions vector files",
    )
    .await;
}
