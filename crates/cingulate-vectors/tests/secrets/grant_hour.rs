use crate::{grant_hour, support, whole_corpus};

#[tokio::test]
async fn grant_hour_samples_match_the_live_handler() {
    whole_corpus::check(
        &support::corpus(grant_hour::CORPUS),
        grant_hour::generate().await,
    );
}
