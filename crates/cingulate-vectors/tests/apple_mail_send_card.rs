#[path = "support/apple_mail_send_card.rs"]
mod apple_mail_send_card;

#[test]
fn filing_bytes_are_pinned() {
    use sha2::{Digest, Sha256};
    let filing =
        std::fs::read(support::corpus(apple_mail_send_card::CORPUS).join("filing.json")).unwrap();
    assert_eq!(
        format!("{:x}", Sha256::digest(filing)),
        "2ee7a04bce08657160e482740749ca07fe4e8bae682a53cf1d9641ff46473e30"
    );
}

#[path = "support/mail_send_card.rs"]
mod mail_send_card;

#[allow(dead_code)]
#[path = "support/phone.rs"]
mod phone;
mod support;
#[allow(dead_code)]
#[path = "support/transient_preview.rs"]
mod transient_preview;
#[allow(dead_code)]
#[path = "support/watch_pending.rs"]
mod watch_pending;

#[tokio::test]
async fn apple_mail_send_card_samples_match_the_live_handler() {
    let root = support::corpus(apple_mail_send_card::CORPUS);
    for (name, bytes) in apple_mail_send_card::generate().await {
        let recorded =
            std::fs::read(root.join(&name)).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(recorded, bytes, "{name} differs from the live handler");
    }
}
