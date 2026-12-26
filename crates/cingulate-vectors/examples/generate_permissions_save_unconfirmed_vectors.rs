#[path = "../tests/support/permissions_deny_revoke.rs"]
mod deny_revoke;
#[path = "../tests/support/permissions_save_unconfirmed.rs"]
mod save_unconfirmed;
#[path = "../tests/support/permissions.rs"]
mod served_permissions;

#[path = "support/output.rs"]
mod output;

#[tokio::main]
async fn main() {
    output::permissions(
        save_unconfirmed::corpus(),
        save_unconfirmed::generate(),
        "save unconfirmed vector files",
    )
    .await;
}
