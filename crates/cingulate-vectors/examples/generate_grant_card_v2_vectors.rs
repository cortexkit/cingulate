#[allow(dead_code)]
#[path = "../tests/support/grant_card.rs"]
mod grant_card;
#[allow(dead_code)]
#[path = "../tests/support/grant_card_v2.rs"]
mod grant_card_v2;
#[allow(dead_code)]
#[path = "../tests/support/phone.rs"]
mod phone;
#[path = "../tests/support/mod.rs"]
mod support;
#[allow(dead_code)]
#[path = "../tests/support/watch_pending.rs"]
mod watch_pending;

use std::{collections::BTreeSet, fs};

#[tokio::main]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(args.is_empty() || args == ["--check"]);
    let check = !args.is_empty();
    for (corpus, files) in [
        (grant_card_v2::CORPUS, grant_card_v2::generate().await),
        (
            grant_card_v2::CORPUS_VAULT,
            grant_card_v2::generate_vault().await,
        ),
        (
            grant_card_v2::CORPUS_V22,
            grant_card_v2::generate_v22().await,
        ),
        (
            grant_card_v2::CORPUS_V23,
            grant_card_v2::generate_v23().await,
        ),
    ] {
        let root = support::corpus(corpus);
        if check {
            let actual: BTreeSet<_> = fs::read_dir(&root)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            assert_eq!(
                actual,
                files.keys().map(|name| (*name).to_owned()).collect(),
                "{corpus} file coverage"
            );
        }
        for (name, bytes) in &files {
            let path = root.join(name);
            if check {
                assert_eq!(fs::read(path).unwrap(), *bytes, "{corpus}/{name}");
            } else if *name != "README.md" && fs::read(&path).ok().as_deref() != Some(bytes) {
                fs::write(path, bytes).unwrap();
            }
        }
        println!(
            "{} {} {corpus} vector files",
            if check { "Checked" } else { "Generated" },
            files.len()
        );
    }
}
