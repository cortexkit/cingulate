#[path = "../tests/support/card_pick_layers.rs"]
mod card_pick_layers;
#[path = "../tests/support/mod.rs"]
mod support;
#[path = "../tests/support/whole_corpus.rs"]
mod whole_corpus;

use std::fs;

use sha2::{Digest, Sha256};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(
        args.is_empty() || args == ["--check"],
        "usage: generate_card_pick_layers_vectors [--check]"
    );
    let root = support::corpus(card_pick_layers::CORPUS);
    let mut files = card_pick_layers::generate().await;
    if args.is_empty() {
        for (name, bytes) in &files {
            fs::write(root.join(name), bytes).unwrap();
        }
        let readme = fs::read(root.join("README.md")).unwrap();
        files.push(("README.md".into(), readme));
        files.sort();
        let sums: String = files
            .iter()
            .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
            .collect();
        fs::write(root.join("SHA256SUMS"), sums).unwrap();
        println!("Generated {}", card_pick_layers::CORPUS);
    } else {
        whole_corpus::check(&root, files);
        println!("Checked {}", card_pick_layers::CORPUS);
    }
}
