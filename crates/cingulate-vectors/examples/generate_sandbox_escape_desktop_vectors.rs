#[path = "../tests/support/sandbox_escape_desktop.rs"]
mod sandbox_escape_desktop;
#[path = "../tests/support/mod.rs"]
mod support;

use std::fs;

use ck_cingulate::DEVELOPMENT_LOCAL_OPERATOR;

#[tokio::main]
async fn main() {
    if DEVELOPMENT_LOCAL_OPERATOR {
        eprintln!(
            "Generate desktop sandbox-escape vectors without ck-cingulate/dev-local-operator"
        );
        std::process::exit(2);
    }
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(args.is_empty() || args == ["--check"]);
    let root = support::corpus(sandbox_escape_desktop::CORPUS);
    let files = sandbox_escape_desktop::generate().await;
    for (name, bytes) in &files {
        if args == ["--check"] {
            assert_eq!(&fs::read(root.join(name)).unwrap(), bytes, "{name}");
        } else if *name != "README.md" {
            fs::write(root.join(name), bytes).unwrap();
        }
    }
    println!(
        "{} {} desktop sandbox-escape vector files",
        if args.is_empty() {
            "Generated"
        } else {
            "Checked"
        },
        files.len()
    );
}
