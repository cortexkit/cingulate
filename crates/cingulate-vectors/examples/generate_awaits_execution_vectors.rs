#[path = "../tests/support/awaits_execution.rs"]
mod awaits_execution;
#[allow(dead_code)]
#[path = "../tests/support/sandbox_escape.rs"]
mod sandbox;
#[path = "../tests/support/mod.rs"]
mod support;

use std::{collections::BTreeSet, fs};

#[tokio::main]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(
        args.is_empty() || args == ["--check"],
        "usage: generate_awaits_execution_vectors [--check]"
    );
    let check = !args.is_empty();
    let root = support::corpus(awaits_execution::CORPUS);
    let files = awaits_execution::generate().await;
    if check {
        let actual: BTreeSet<_> = fs::read_dir(&root)
            .unwrap()
            .map(|file| file.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(actual, files.keys().cloned().collect());
    }
    for (name, bytes) in &files {
        if check {
            assert_eq!(fs::read(root.join(name)).unwrap(), *bytes, "{name}");
        } else {
            fs::write(root.join(name), bytes).unwrap();
        }
    }
    println!(
        "{} {} awaits-execution files",
        if check { "Checked" } else { "Generated" },
        files.len()
    );
}
