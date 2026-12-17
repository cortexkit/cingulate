#[path = "../tests/support/answer_uptime.rs"]
mod answer_uptime;
#[path = "../tests/support/mod.rs"]
mod support;

#[tokio::main]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(
        args.is_empty() || args == ["--check"],
        "usage: generate_answer_uptime_vectors [--check]"
    );
    answer_uptime::check_or_write(!args.is_empty()).await;
}
