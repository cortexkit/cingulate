use crate::apple_mail_send_card;
use crate::support;
use crate::whole_corpus;

#[tokio::test]
async fn apple_mail_send_card_samples_match_the_live_handler() {
    let root = support::corpus(apple_mail_send_card::CORPUS);
    let mut files = apple_mail_send_card::generate().await;
    // The recorded filing is the input; wire/pins.rs holds its bytes.
    let filing = "filing.json";
    files.insert(filing.into(), std::fs::read(root.join(filing)).unwrap());
    whole_corpus::check(&root, files);
}
