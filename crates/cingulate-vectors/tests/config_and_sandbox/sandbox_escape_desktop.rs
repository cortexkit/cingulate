use crate::sandbox_escape_desktop;
use crate::support;
use crate::whole_corpus;

#[tokio::test]
async fn desktop_sandbox_escape_vectors_match_trusted_handler() {
    whole_corpus::check(
        &support::corpus(sandbox_escape_desktop::CORPUS),
        sandbox_escape_desktop::generate().await,
    );
}
