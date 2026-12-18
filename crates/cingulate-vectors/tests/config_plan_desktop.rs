#[path = "support/config_plan.rs"]
mod config_plan;
#[path = "support/config_plan_desktop.rs"]
mod config_plan_desktop;
#[path = "support/phone.rs"]
#[allow(dead_code)]
mod phone;
mod support;
#[path = "support/watch_pending.rs"]
#[allow(dead_code)]
mod watch_pending;

use sha2::{Digest, Sha256};

#[tokio::test]
async fn config_plan_desktop_served_vectors_and_checksums() {
    let root = support::corpus(config_plan_desktop::CORPUS);
    let files = config_plan_desktop::generate().await;
    for (name, bytes) in &files {
        assert_eq!(std::fs::read(root.join(name)).unwrap(), *bytes, "{name}");
    }
    let sums = std::fs::read_to_string(root.join("SHA256SUMS")).unwrap();
    assert_eq!(
        sums.lines().count(),
        files.len() + config_plan_desktop::FROZEN.len() + 1
    );
    for line in sums.lines() {
        let (hash, name) = line.split_once("  ").unwrap();
        assert!(
            name == "README.md"
                || files.contains_key(name)
                || config_plan_desktop::FROZEN.contains(&name),
            "unexpected {name}"
        );
        assert_eq!(
            hash,
            format!(
                "{:x}",
                Sha256::digest(std::fs::read(root.join(name)).unwrap())
            )
        );
    }
}
