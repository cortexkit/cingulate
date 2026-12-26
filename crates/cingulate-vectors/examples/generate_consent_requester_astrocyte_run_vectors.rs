#[path = "../tests/support/consent_requester_astrocyte_run.rs"]
mod consent_requester_astrocyte_run;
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
        "usage: generate_consent_requester_astrocyte_run_vectors [--check]"
    );
    let root = support::corpus(consent_requester_astrocyte_run::CORPUS);
    let mut files = consent_requester_astrocyte_run::generate().await;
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
        println!("Generated {}", consent_requester_astrocyte_run::CORPUS);
    } else {
        whole_corpus::check(&root, files);
        println!("Checked {}", consent_requester_astrocyte_run::CORPUS);
    }
}
