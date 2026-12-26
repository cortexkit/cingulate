#[path = "../tests/support/permissions_deny_revoke.rs"]
mod deny_revoke;
#[path = "../tests/support/permissions_no_bus.rs"]
mod no_bus;
#[path = "../tests/support/permissions.rs"]
mod served_permissions;

#[path = "support/output.rs"]
mod output;

#[tokio::main]
async fn main() {
    output::permissions(no_bus::corpus(), no_bus::generate(), "no-bus vector files").await;
}
