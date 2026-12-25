use crate::support;
use crate::transient_preview_once;
use crate::whole_corpus;

#[tokio::test]
async fn transient_preview_once_samples_match_the_live_handler() {
    whole_corpus::check(
        &support::corpus(transient_preview_once::CORPUS),
        transient_preview_once::generate().await,
    );
}
