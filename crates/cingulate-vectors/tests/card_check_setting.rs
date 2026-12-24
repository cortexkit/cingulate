#[path = "support/card_check_setting.rs"]
mod card_check_setting;
#[allow(dead_code)]
#[path = "support/phone.rs"]
mod phone;
mod support;
#[allow(dead_code)]
#[path = "support/watch_pending.rs"]
mod watch_pending;

#[tokio::test]
async fn card_check_setting_samples_match_the_live_handler() {
    let root = support::corpus(card_check_setting::CORPUS);
    for (name, bytes) in card_check_setting::generate().await {
        let recorded =
            std::fs::read(root.join(&name)).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert!(recorded == bytes, "{name} differs from the live handler");
    }
}
