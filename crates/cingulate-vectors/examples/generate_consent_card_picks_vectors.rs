#[path = "../tests/support/card_picks.rs"]
mod card_picks;
#[path = "../tests/support/mod.rs"]
mod support;

use std::fs;

use card_picks::Version;

#[tokio::main]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(args.is_empty() || args == ["--check"]);
    let check = args == ["--check"];
    for version in [Version::V1, Version::V2] {
        let corpus = version.corpus();
        let root = support::corpus(corpus);
        let files = card_picks::generate(version).await;
        for (name, bytes) in &files {
            if check {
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
            if check { "Checked" } else { "Generated" },
            files.len()
        );
    }
}
