#[path = "../tests/support/permissions_deny_revoke.rs"]
mod deny_revoke;
#[path = "../tests/support/permissions_last_read.rs"]
mod last_read;
#[path = "../tests/support/permissions.rs"]
mod served_permissions;

use std::fs;

#[tokio::main]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(args.is_empty() || args == ["--check"]);
    let root = last_read::corpus();
    let files = last_read::generate().await;
    for (name, bytes) in &files {
        if args == ["--check"] {
            assert_eq!(&fs::read(root.join(name)).unwrap(), bytes, "{name}");
        } else if *name != "README.md" {
            fs::write(root.join(name), bytes).unwrap();
        }
    }
    println!(
        "{} {} last-read permissions vector files",
        if args.is_empty() {
            "Generated"
        } else {
            "Checked"
        },
        files.len()
    );
}
