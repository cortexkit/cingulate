#[path = "../tests/support/permissions_catalog_state.rs"]
mod catalog_state;
#[path = "../tests/support/permissions_deny_revoke.rs"]
mod deny_revoke;
#[path = "../tests/support/permissions.rs"]
mod served_permissions;

#[path = "support/output.rs"]
mod output;

// Each read of an incomplete list waits for the missing modules, so the clock
// is paused and jumps ahead.
#[tokio::main(flavor = "current_thread", start_paused = true)]
async fn main() {
    output::permissions(
        catalog_state::corpus(),
        catalog_state::generate(),
        "catalog state vector files",
    )
    .await;
}
