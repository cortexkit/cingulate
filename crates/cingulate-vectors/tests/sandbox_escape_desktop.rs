#[path = "support/sandbox_escape_desktop.rs"]
mod sandbox_escape_desktop;
mod support;

use std::fs;

#[tokio::test]
async fn flagged_sandbox_escape_uses_only_the_existing_command_check() {
    sandbox_escape_desktop::cases(true).await;
}

#[tokio::test]
async fn desktop_sandbox_escape_vectors_match_trusted_handler() {
    let root = support::corpus(sandbox_escape_desktop::CORPUS);
    for (name, generated) in sandbox_escape_desktop::generate().await {
        assert_eq!(fs::read(root.join(name)).unwrap(), generated, "{name}");
    }
}
