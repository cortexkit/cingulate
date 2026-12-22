#[path = "../tests/support/apple_mail_send_card.rs"]
mod apple_mail_send_card;
#[path = "../tests/support/mail_send_card.rs"]
mod mail_send_card;
#[allow(dead_code)]
#[path = "../tests/support/phone.rs"]
mod phone;
#[path = "../tests/support/mod.rs"]
mod support;
#[allow(dead_code)]
#[path = "../tests/support/transient_preview.rs"]
mod transient_preview;
#[allow(dead_code)]
#[path = "../tests/support/watch_pending.rs"]
mod watch_pending;

use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(
        args.is_empty() || args == ["--check"],
        "usage: generate_apple_mail_send_card_vectors [--check]"
    );
    let check = !args.is_empty();
    let root = support::corpus(apple_mail_send_card::CORPUS);
    let mut files = apple_mail_send_card::generate().await;
    for name in ["README.md", "filing.json"] {
        files.insert(name.into(), fs::read(root.join(name)).unwrap());
    }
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
        } else if name != "README.md"
            && name != "filing.json"
            && fs::read(&path).ok().as_deref() != Some(bytes)
        {
            fs::write(&path, bytes).unwrap();
        }
    }
    println!(
        "{} {} {} files from the consent handler",
        if check { "Checked" } else { "Generated" },
        files.len(),
        apple_mail_send_card::CORPUS
    );
}
