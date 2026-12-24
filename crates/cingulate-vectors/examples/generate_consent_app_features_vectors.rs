#[path = "../tests/support/consent_app_features.rs"]
mod consent_app_features;
#[path = "../tests/support/mod.rs"]
mod support;

use std::{collections::BTreeSet, fs};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(
        args.is_empty() || args == ["--check"],
        "usage: generate_consent_app_features_vectors [--check]"
    );
    let check = !args.is_empty();
    let root = support::corpus(consent_app_features::CORPUS);
    let files = consent_app_features::generate().await;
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
        consent_app_features::CORPUS
    );
}
