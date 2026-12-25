use crate::answer_uptime;

#[tokio::test]
async fn answering_routes_keep_host_uptime_on_requester_reads_only() {
    answer_uptime::check_or_write(true).await;
}
