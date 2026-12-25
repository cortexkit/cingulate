#[allow(dead_code)]
#[path = "../tests/support/grant_card.rs"]
mod grant_card;
#[allow(dead_code)]
#[path = "../tests/support/grant_card_secrets.rs"]
mod grant_card_secrets;
#[allow(dead_code)]
#[path = "../tests/support/grant_card_v2.rs"]
mod grant_card_v2;
#[allow(dead_code)]
#[path = "../tests/support/grant_secrets_input.rs"]
mod grant_secrets_input;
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
    let corpus = grant_card_secrets::CORPUS;
    let root = support::corpus(corpus);
    let files = grant_card_secrets::generate().await;
    if check {
        let actual: BTreeSet<_> = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(
            actual,
            files.keys().map(|name| (*name).to_owned()).collect()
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
