use crate::apple_mail_send_card;
use crate::support;

#[tokio::test]
async fn apple_mail_send_card_samples_match_the_live_handler() {
    let root = support::corpus(apple_mail_send_card::CORPUS);
    for (name, bytes) in apple_mail_send_card::generate().await {
        let recorded =
            std::fs::read(root.join(&name)).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(recorded, bytes, "{name} differs from the live handler");
    }
}
