#[path = "support/presence.rs"]
mod presence;

use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs};

#[tokio::test(start_paused = true)]
async fn presence_vectors_regenerate_byte_for_byte() {
    let root = presence::root();
    let mut files = presence::generate().await;
    files.insert(
        "README.md".into(),
        fs::read(root.join("README.md")).unwrap(),
    );
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    let actual: BTreeSet<_> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(actual, files.keys().cloned().collect());
    for (name, bytes) in files {
        assert_eq!(fs::read(root.join(&name)).unwrap(), bytes, "{name}");
    }
}

#[test]
fn presence_v1_checksum_manifest_pin() {
    let root = presence::root().with_file_name("presence-v1");
    assert_checksum_manifest_pin(
        &root,
        "248dcf56628d7c8212551cf54152c3979b10f45066ad8e4968d20d0eabbc0427",
    );
}

#[test]
fn presence_v2_checksum_manifest_pin() {
    assert_checksum_manifest_pin(
        &presence::root(),
        "d2fce0c17a7da8723efe6f13080473465ebf23d3a7e4d56f70f18a36086c3cb3",
    );
}

fn assert_checksum_manifest_pin(root: &std::path::Path, pin: &str) {
    let manifest = fs::read(root.join("SHA256SUMS")).unwrap();
    assert_eq!(format!("{:x}", Sha256::digest(&manifest)), pin);
    for line in std::str::from_utf8(&manifest).unwrap().lines() {
        let (digest, name) = line.split_once("  ").unwrap();
        assert_eq!(
            format!("{:x}", Sha256::digest(fs::read(root.join(name)).unwrap())),
            digest,
            "{name}"
        );
    }
}
