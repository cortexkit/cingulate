#[path = "../tests/support/vault_recovery_transfer_statements.rs"]
mod vault_recovery_transfer_statements;
#[path = "../tests/support/whole_corpus.rs"]
mod whole_corpus;

use sha2::{Digest, Sha256};
use std::{fs, path::Path};

use vault_recovery_transfer_statements::{generate, CORPUS};

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(
        args.is_empty() || args == ["--check"],
        "usage: generate_vault_recovery_transfer_statements_vectors [--check]"
    );
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors")
        .join(CORPUS);
    let mut files = generate();
    if args.is_empty() {
        files.insert(
            "README.md".into(),
            fs::read(root.join("README.md")).unwrap(),
        );
        let sums: String = files
            .iter()
            .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
            .collect();
        for (name, bytes) in files {
            if name != "README.md" {
                fs::write(root.join(name), bytes).unwrap();
            }
        }
        fs::write(root.join("SHA256SUMS"), sums).unwrap();
        println!("Generated {CORPUS}");
    } else {
        whole_corpus::check(&root, files);
        println!("Checked {CORPUS}");
    }
}
