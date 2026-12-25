use crate::card_check_setting;
use crate::support;
use crate::whole_corpus;

#[tokio::test]
async fn card_check_setting_samples_match_the_live_handler() {
    whole_corpus::check(
        &support::corpus(card_check_setting::CORPUS),
        card_check_setting::generate().await,
    );
}
