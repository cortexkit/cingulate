use crate::{secret_sign_in, support, whole_corpus};

#[tokio::test]
async fn secret_sign_in_samples_match_the_live_handler() {
    whole_corpus::check(
        &support::corpus(secret_sign_in::CORPUS),
        secret_sign_in::generate().await,
    );
}
