#[allow(dead_code)]
#[path = "../tests/support/desktop_answers_requester.rs"]
mod desktop_answers_requester;
#[path = "../tests/support/flow_secrets.rs"]
mod flow_secrets;
#[path = "../tests/support/manifest_binding.rs"]
mod manifest_binding;
#[path = "../tests/support/secret_use.rs"]
mod secret_use;
#[path = "../tests/support/mod.rs"]
mod support;

use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(
        args.is_empty() || args == ["--check"],
        "usage: generate_desktop_answers_requester_vectors [--check]"
    );
    let check = !args.is_empty();
    let root = support::corpus(desktop_answers_requester::CORPUS);
    let mut files = desktop_answers_requester::generate().await;
    files.insert(
        "README.md".into(),
        fs::read(root.join("README.md")).expect("corpus README"),
    );
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    if check {
        let actual: BTreeSet<_> = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(
            actual,
            files.keys().cloned().collect(),
            "corpus file coverage"
        );
    } else {
        fs::create_dir_all(&root).unwrap();
    }
    for (name, bytes) in &files {
        let path = root.join(name);
        if check {
            assert_eq!(
                fs::read(&path).unwrap(),
                *bytes,
                "{} differs",
                path.display()
            );
        } else if name != "README.md" && fs::read(&path).ok().as_deref() != Some(bytes) {
            fs::write(&path, bytes).unwrap();
        }
    }
    println!(
        "{} {} {} files from the consent handler",
        if check { "Checked" } else { "Generated" },
        files.len(),
        desktop_answers_requester::CORPUS
    );
}
