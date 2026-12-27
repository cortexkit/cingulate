#[allow(dead_code)]
#[path = "../tests/support/answer_history.rs"]
mod answer_history;
#[path = "../tests/support/mod.rs"]
mod support;
#[path = "../tests/support/whole_corpus.rs"]
mod whole_corpus;

use answer_history::words_vectors::{generate, CORPUS};
use sha2::{Digest, Sha256};
use std::fs;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(
        args.is_empty() || args == ["--check"],
        "usage: generate_answer_history_words_vectors [--check]"
    );
    let root = support::corpus(CORPUS);
    let mut files = generate().await;
    if args.is_empty() {
        for (name, bytes) in &files {
            fs::write(root.join(name), bytes).unwrap();
        }
        files.push((
            "README.md".into(),
            fs::read(root.join("README.md")).unwrap(),
        ));
        files.sort();
        let sums: String = files
            .iter()
            .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
            .collect();
        fs::write(root.join("SHA256SUMS"), sums).unwrap();
        println!("Generated {CORPUS}");
    } else {
        whole_corpus::check(&root, files);
        println!("Checked {CORPUS}");
    }
}
