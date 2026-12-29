#[allow(dead_code)]
#[path = "../tests/support/phone.rs"]
mod phone;
#[allow(dead_code)]
#[path = "../tests/support/recovery_transfer.rs"]
mod recovery_transfer;
#[allow(dead_code)]
#[path = "../tests/support/recovery_transfer_served.rs"]
mod recovery_transfer_served;
#[path = "../tests/support/mod.rs"]
mod support;
#[allow(dead_code)]
#[path = "../tests/support/watch_pending.rs"]
mod watch_pending;

use std::{collections::BTreeSet, fs, path::PathBuf};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let (root, check) = match args.as_slice() {
        [] => (
            support::corpus(recovery_transfer_served::OWNER_CORPUS),
            false,
        ),
        [arg] if arg == "--check" => (
            support::corpus(recovery_transfer_served::OWNER_CORPUS),
            true,
        ),
        [arg, path] if arg == "--output" => (PathBuf::from(path), false),
        _ => {
            panic!("usage: generate_vault_recovery_transfer_owner_vectors [--check | --output DIR]")
        }
    };
    let expected = recovery_transfer_served::generate_owner().await;
    if check {
        let actual: BTreeSet<_> = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(actual, expected.keys().cloned().collect(), "file coverage");
    } else {
        fs::create_dir_all(&root).unwrap();
    }
    for (name, bytes) in &expected {
        let path = root.join(name);
        if check {
            assert_eq!(fs::read(&path).unwrap(), *bytes, "{name}");
        } else if name != "README.md" || !path.exists() {
            fs::write(path, bytes).unwrap();
        }
    }
    println!(
        "{} {} recovery transfer owner files",
        if check { "Checked" } else { "Generated" },
        expected.len()
    );
}
