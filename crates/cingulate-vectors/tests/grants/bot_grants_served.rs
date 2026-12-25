use crate::bot_grants_served;
use crate::support;
use crate::whole_corpus;

#[tokio::test]
async fn bot_grants_served_samples_match_live_handler() {
    whole_corpus::check(
        &support::corpus(bot_grants_served::CORPUS),
        bot_grants_served::generate().await,
    );
}
