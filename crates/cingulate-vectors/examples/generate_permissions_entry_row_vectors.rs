#[path = "../tests/support/permissions_entry_row.rs"]
mod entry_row;
#[path = "../tests/support/permissions.rs"]
mod served_permissions;

#[tokio::main]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(args.is_empty() || args == ["--check"]);
    let files = entry_row::generate().await;
    for (name, bytes) in &files {
        let path = entry_row::corpus().join(name);
        if args == ["--check"] {
            assert_eq!(std::fs::read(path).unwrap(), *bytes, "{name}");
        } else if *name != "README.md" {
            std::fs::write(path, bytes).unwrap();
        }
    }
    println!(
        "{} {} entry row files",
        if args.is_empty() {
            "Generated"
        } else {
            "Checked"
        },
        files.len()
    );
}
