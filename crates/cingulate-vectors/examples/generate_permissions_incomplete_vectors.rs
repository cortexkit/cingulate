#[path = "../tests/support/permissions_deny_revoke.rs"]
mod deny_revoke;
#[path = "../tests/support/permissions_incomplete.rs"]
mod permissions_incomplete;
#[path = "../tests/support/permissions.rs"]
mod served_permissions;

#[path = "support/output.rs"]
mod output;

#[tokio::main]
async fn main() {
    output::permissions(
        permissions_incomplete::corpus(),
        permissions_incomplete::generate(),
        "incomplete permissions vector files",
    )
    .await;
}
