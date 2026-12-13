#[path = "../tests/support/fleet_setting_publish.rs"]
mod vectors;

use std::{collections::BTreeSet, fs, path::Path};

#[tokio::main]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(args.is_empty() || args == ["--check"]);
    let check = !args.is_empty();
    let root =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/fleet-setting-publish-v1");
    let files = vectors::generate(&root).await;
    if check {
        let actual: BTreeSet<_> = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(
            actual,
            files.keys().map(|name| (*name).to_owned()).collect()
        );
    }
    for (name, bytes) in &files {
        if check {
            assert_eq!(fs::read(root.join(name)).unwrap(), *bytes, "{name}");
        } else if *name != "README.md" {
            fs::write(root.join(name), bytes).unwrap();
        }
    }
    println!(
        "{} {} fleet setting vector files",
        if check { "Checked" } else { "Generated" },
        files.len()
    );
}
