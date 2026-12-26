use crate::{secret_hour, support, whole_corpus};

#[tokio::test]
async fn secret_hour_samples_match_the_live_handler() {
    whole_corpus::check(
        &support::corpus(secret_hour::CORPUS),
        secret_hour::generate().await,
    );
}
