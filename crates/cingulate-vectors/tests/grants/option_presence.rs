use crate::option_presence;
use crate::support;
use crate::whole_corpus;

#[tokio::test]
async fn option_presence_samples_match_the_live_handler() {
    whole_corpus::check(
        &support::corpus(option_presence::CORPUS),
        option_presence::generate().await,
    );
}
