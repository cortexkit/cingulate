#[path = "../tests/support/flow_entry_statements.rs"]
mod flow_entry_statements;
#[path = "../tests/support/flow_secrets.rs"]
mod flow_secrets;
#[allow(dead_code)]
#[path = "../tests/support/phone.rs"]
mod phone;
#[path = "../tests/support/secret_use.rs"]
mod secret_use;
#[path = "../tests/support/mod.rs"]
mod support;
#[allow(dead_code)]
#[path = "../tests/support/watch_pending.rs"]
mod watch_pending;

#[tokio::main]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(args.is_empty() || args == ["--check"]);
    let files = flow_entry_statements::generate().await;
    let count = files.len();
    if args.is_empty() {
        let root = support::corpus(flow_entry_statements::CORPUS);
        for (name, bytes) in files {
            if !matches!(name.as_str(), "README.md" | flow_entry_statements::SOURCE) {
                std::fs::write(root.join(name), bytes).unwrap();
            }
        }
        println!("Generated {count} flow-install entry statement files");
    } else {
        flow_entry_statements::check(files);
        println!("Checked {count} flow-install entry statement files");
    }
}
