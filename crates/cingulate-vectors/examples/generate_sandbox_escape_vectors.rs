#[path = "../tests/support/sandbox_escape.rs"]
mod sandbox_escape;
#[path = "../tests/support/mod.rs"]
mod support;

use std::fs;

#[tokio::main]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(args.is_empty() || args == ["--check"]);
    for (corpus, files) in [
        (sandbox_escape::CORPUS, sandbox_escape::generate().await),
        (
            sandbox_escape::WORKER_TITLE_CORPUS,
            sandbox_escape::generate_worker_title().await,
        ),
    ] {
        let root = support::corpus(corpus);
        for (name, bytes) in &files {
            if args == ["--check"] {
                assert_eq!(
                    &fs::read(root.join(name)).unwrap(),
                    bytes,
                    "{corpus}/{name}"
                );
            } else if *name != "README.md" {
                fs::write(root.join(name), bytes).unwrap();
            }
        }
        println!(
            "{} {} {corpus} vector files",
            if args.is_empty() {
                "Generated"
            } else {
                "Checked"
            },
            files.len()
        );
    }
}
