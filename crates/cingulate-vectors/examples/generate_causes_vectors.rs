#[path = "../tests/support/causes.rs"]
mod causes;
#[allow(dead_code)]
#[path = "../tests/support/list_signature.rs"]
mod list_signature;
#[allow(dead_code)]
#[path = "../tests/support/permissions_sign.rs"]
mod permissions_sign;
#[path = "../tests/support/permissions.rs"]
mod served_permissions;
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
        "usage: generate_causes_vectors [--check]"
    );
    let root = support::corpus(causes::CORPUS);
    let mut files = causes::generate().await;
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
        println!("Generated {}", causes::CORPUS);
    } else {
        whole_corpus::check(&root, files);
        println!("Checked {}", causes::CORPUS);
    }
}
