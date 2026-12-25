//! The one comparison of a folder of recorded samples with its generator.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use sha2::{Digest, Sha256};

/// Fails unless the folder holds exactly the generated files, its README and its
/// `SHA256SUMS`, and every file has the same bytes. A generator that leaves out
/// those two gets the README from the folder and the list of checksums made here.
pub fn check<N: AsRef<str>>(root: &Path, generated: impl IntoIterator<Item = (N, Vec<u8>)>) {
    let mut files: BTreeMap<String, Vec<u8>> = generated
        .into_iter()
        .map(|(name, bytes)| (name.as_ref().to_owned(), bytes))
        .collect();
    assert!(!files.is_empty(), "{}: nothing generated", root.display());
    files
        .entry("README.md".into())
        .or_insert_with(|| fs::read(root.join("README.md")).unwrap());
    let sums: String = files
        .iter()
        .filter(|(name, _)| *name != "SHA256SUMS")
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files
        .entry("SHA256SUMS".into())
        .or_insert_with(|| sums.into_bytes());
    let recorded: BTreeSet<String> = fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(
        recorded,
        files.keys().cloned().collect(),
        "{}: the folder and the generator name other files",
        root.display()
    );
    for (name, bytes) in files {
        assert!(
            fs::read(root.join(&name)).unwrap() == bytes,
            "{}/{name} differs from what the generator makes now",
            root.display()
        );
    }
}
