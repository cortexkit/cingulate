#[path = "../tests/support/config_plan.rs"]
mod config_plan;
#[path = "../tests/support/config_plan_desktop.rs"]
mod config_plan_desktop;
#[path = "../tests/support/frozen_corpus.rs"]
mod frozen_corpus;
#[path = "../tests/support/phone.rs"]
#[allow(dead_code)]
mod phone;
#[path = "../tests/support/mod.rs"]
mod support;
#[path = "../tests/support/watch_pending.rs"]
#[allow(dead_code)]
mod watch_pending;

use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf};

#[tokio::main]
async fn main() {
    let source = support::corpus(config_plan_desktop::CORPUS);
    let args: Vec<_> = std::env::args().skip(1).collect();
    let (root, check) = match args.as_slice() {
        [] => (source.clone(), false),
        [flag] if flag == "--check" => (source.clone(), true),
        [flag, path] if flag == "--output" => (PathBuf::from(path), false),
        _ => panic!("usage: generate_config_plan_desktop_vectors [--check | --output DIRECTORY]"),
    };
    fs::create_dir_all(&root).unwrap();
    let mut files = config_plan_desktop::generate().await;
    frozen_corpus::extend(&source, config_plan_desktop::FROZEN, &mut files);
    files.insert(
        "README.md".into(),
        fs::read(source.join("README.md")).unwrap(),
    );
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    for (name, bytes) in &files {
        if check {
            assert_eq!(fs::read(root.join(name)).unwrap(), *bytes, "{name}");
        } else {
            fs::write(root.join(name), bytes).unwrap();
        }
    }
    println!(
        "{} {} files from the Cingulate handler",
        if check { "Checked" } else { "Generated" },
        files.len()
    );
}
