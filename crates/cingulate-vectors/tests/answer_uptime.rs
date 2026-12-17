#[path = "support/answer_uptime.rs"]
mod answer_uptime;
mod support;

#[tokio::test]
async fn answering_routes_keep_host_uptime_on_requester_reads_only() {
    answer_uptime::check_or_write(true).await;
}
