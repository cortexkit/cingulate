#[path = "../tests/support/fleet_setting_publish.rs"]
mod vectors;

use std::{collections::BTreeSet, fs, path::Path};

#[tokio::main]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(args.is_empty() || args == ["--check"]);
    let check = !args.is_empty();
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let v1_root = manifest.join("../../test-vectors/fleet-setting-publish-v1");
    let v12_root = manifest.join("../../test-vectors/fleet-setting-publish-v1.2");
    for (name, root, files) in [
        (
            "fleet-setting-publish-v1",
            v1_root.clone(),
            vectors::generate(&v1_root).await,
        ),
        (
            "fleet-setting-publish-v1.2",
            v12_root.clone(),
            vectors::generate_v1_2(&v1_root, &v12_root).await,
        ),
    ] {
        if check {
            let actual: BTreeSet<_> = fs::read_dir(&root)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            assert_eq!(
                actual,
                files.keys().map(|name| (*name).to_owned()).collect(),
                "{name} file coverage"
            );
        }
        for (file, bytes) in &files {
            if check {
                assert_eq!(fs::read(root.join(file)).unwrap(), *bytes, "{name}/{file}");
            } else if *file != "README.md" {
                fs::write(root.join(file), bytes).unwrap();
            }
        }
        println!(
            "{} {} {name} fleet setting vector files",
            if check { "Checked" } else { "Generated" },
            files.len()
        );
    }
}
