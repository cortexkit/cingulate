#[path = "../tests/support/permissions_catalog_state.rs"]
mod catalog_state;
#[path = "../tests/support/permissions_deny_revoke.rs"]
mod deny_revoke;
#[path = "../tests/support/permissions.rs"]
mod served_permissions;

use std::fs;

// Each read of an incomplete list waits for the missing modules, so the clock
// is paused and jumps ahead.
#[tokio::main(flavor = "current_thread", start_paused = true)]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(args.is_empty() || args == ["--check"]);
    let root = catalog_state::corpus();
    let files = catalog_state::generate().await;
    for (name, bytes) in &files {
        if args == ["--check"] {
            assert_eq!(&fs::read(root.join(name)).unwrap(), bytes, "{name}");
        } else if *name != "README.md" {
            fs::write(root.join(name), bytes).unwrap();
        }
    }
    println!(
        "{} {} catalog state vector files",
        if args.is_empty() {
            "Generated"
        } else {
            "Checked"
        },
        files.len()
    );
}
