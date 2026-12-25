#[allow(dead_code)]
#[path = "../tests/support/bot_grants_served.rs"]
mod bot_grants_served;
#[allow(dead_code)]
#[path = "../tests/support/grant_card.rs"]
mod grant_card;
#[allow(dead_code)]
#[path = "../tests/support/grant_card_v2.rs"]
mod grant_card_v2;
#[allow(dead_code)]
#[path = "../tests/support/phone.rs"]
mod phone;
#[path = "../tests/support/permissions.rs"]
mod served_permissions;
#[path = "../tests/support/mod.rs"]
mod support;
#[allow(dead_code)]
#[path = "../tests/support/watch_pending.rs"]
mod watch_pending;

use std::{collections::BTreeSet, fs};

use sha2::{Digest, Sha256};

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[tokio::main]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(args.is_empty() || args == ["--check"]);
    let check = !args.is_empty();
    let corpus = bot_grants_served::CORPUS;
    let root = support::corpus(corpus);

    let cases = bot_grants_served::generate_cases().await;
    let mut cases_bytes = serde_json::to_vec_pretty(&cases).unwrap();
    cases_bytes.push(b'\n');
    let mut files = std::collections::BTreeMap::new();
    files.insert("cases.json".to_owned(), cases_bytes);
    let mut named = serde_json::to_vec_pretty(&bot_grants_served::named_cards().await).unwrap();
    named.push(b'\n');
    files.insert("named-cards.json".to_owned(), named);
    for (name, bytes) in bot_grants_served::served_permissions_files().await {
        files.insert(name, bytes);
    }
    let readme = fs::read(root.join("README.md")).unwrap();
    let mut sums = String::new();
    let mut listed: Vec<(&String, &Vec<u8>)> = files.iter().collect();
    let readme_name = "README.md".to_owned();
    listed.push((&readme_name, &readme));
    listed.sort_by(|a, b| a.0.cmp(b.0));
    for (name, bytes) in listed {
        sums.push_str(&format!("{}  {name}\n", sha256(bytes)));
    }
    files.insert("SHA256SUMS".into(), sums.into_bytes());

    if check {
        let actual: BTreeSet<_> = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(
            actual,
            files
                .keys()
                .cloned()
                .chain(["README.md".to_owned()])
                .collect(),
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
