use crate::card_check_setting;
use crate::support;

#[tokio::test]
async fn card_check_setting_samples_match_the_live_handler() {
    let root = support::corpus(card_check_setting::CORPUS);
    for (name, bytes) in card_check_setting::generate().await {
        let recorded =
            std::fs::read(root.join(&name)).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert!(recorded == bytes, "{name} differs from the live handler");
    }
}
