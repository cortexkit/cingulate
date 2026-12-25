use crate::option_presence;
use crate::support;

#[tokio::test]
async fn option_presence_samples_match_the_live_handler() {
    let root = support::corpus(option_presence::CORPUS);
    for (name, bytes) in option_presence::generate().await {
        let recorded =
            std::fs::read(root.join(&name)).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert!(recorded == bytes, "{name} differs from the live handler");
    }
}
