use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, path::Path};

pub fn extend(root: &Path, names: &[&str], files: &mut BTreeMap<String, Vec<u8>>) {
    let sums = fs::read_to_string(root.join("SHA256SUMS")).unwrap();
    for &name in names {
        let expected = sums
            .lines()
            .filter_map(|line| line.split_once("  "))
            .find_map(|(hash, file)| (file == name).then_some(hash))
            .unwrap_or_else(|| panic!("missing pinned checksum for {name}"));
        let bytes = fs::read(root.join(name)).unwrap();
        assert_eq!(format!("{:x}", Sha256::digest(&bytes)), expected, "{name}");
        assert!(files.insert(name.into(), bytes).is_none(), "{name}");
    }
}
