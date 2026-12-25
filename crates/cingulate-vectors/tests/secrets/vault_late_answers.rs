use crate::grant_variants;
use crate::vault_late_answers;

#[tokio::test]
async fn vault_late_answers_match_the_live_handler() {
    grant_variants::write_files(
        vault_late_answers::CORPUS,
        vault_late_answers::generate().await,
        true,
    );
}
