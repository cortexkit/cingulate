use crate::last_read;
use crate::whole_corpus;

#[tokio::test]
async fn last_read_samples_replay_byte_for_byte() {
    whole_corpus::check(&last_read::corpus(), last_read::generate().await);
}

#[tokio::test]
async fn ready_but_unreadable_holder_gets_only_a_durable_revoke() {
    last_read::assert_ready_but_unreadable_revoke_is_only_queued().await;
}
