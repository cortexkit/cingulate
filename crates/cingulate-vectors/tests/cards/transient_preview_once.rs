use crate::support;
use crate::transient_preview_once;

#[tokio::test]
async fn transient_preview_once_samples_match_the_live_handler() {
    let root = support::corpus(transient_preview_once::CORPUS);
    for (name, bytes) in transient_preview_once::generate().await {
        let recorded =
            std::fs::read(root.join(&name)).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert!(recorded == bytes, "{name} differs from the live handler");
    }
}
