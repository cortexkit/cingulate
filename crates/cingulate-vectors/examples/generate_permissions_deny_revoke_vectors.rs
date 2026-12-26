#[path = "../tests/support/permissions_deny_revoke.rs"]
mod deny_revoke;
#[path = "../tests/support/permissions.rs"]
mod served_permissions;

#[path = "support/output.rs"]
mod output;

#[tokio::main]
async fn main() {
    output::permissions(
        deny_revoke::corpus(),
        deny_revoke::generate(),
        "deny revoke vector files",
    )
    .await;
}
