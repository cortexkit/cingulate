mod support;
#[path = "support/windows_paths.rs"]
mod windows_paths;

#[tokio::test]
async fn windows_paths_samples_match_the_live_handler() {
    let root = support::corpus(windows_paths::CORPUS);
    for (name, bytes) in windows_paths::generate().await {
        let recorded =
            std::fs::read(root.join(&name)).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert!(recorded == bytes, "{name} differs from the live handler");
    }
}
