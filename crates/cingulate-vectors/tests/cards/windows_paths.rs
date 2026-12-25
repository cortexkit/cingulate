use crate::support;
use crate::whole_corpus;
use crate::windows_paths;

#[tokio::test]
async fn windows_paths_samples_match_the_live_handler() {
    whole_corpus::check(
        &support::corpus(windows_paths::CORPUS),
        windows_paths::generate().await,
    );
}
