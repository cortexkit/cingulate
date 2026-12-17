#[allow(dead_code)]
#[path = "../tests/support/phone.rs"]
mod phone;
#[path = "../tests/support/mod.rs"]
mod support;
#[path = "../tests/support/vault_recovery_passkey_served.rs"]
mod vault_recovery_passkey_served;
#[allow(dead_code)]
#[path = "../tests/support/watch_pending.rs"]
mod watch_pending;

use std::{collections::BTreeSet, fs};

#[tokio::main]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(
        args.is_empty() || args == ["--check"],
        "usage: generate_vault_recovery_passkey_served_vectors [--check]"
    );
    let check = !args.is_empty();
    let root = support::corpus(vault_recovery_passkey_served::CORPUS);
    let expected = vault_recovery_passkey_served::generate().await;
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
        } else if name != "README.md" {
            fs::write(path, bytes).unwrap();
        }
    }
    println!(
        "{} {} vault recovery passkey served files",
        if check { "Checked" } else { "Generated" },
        expected.len()
    );
}
