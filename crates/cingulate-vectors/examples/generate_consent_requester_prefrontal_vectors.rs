#[path = "../tests/support/consent_requester_prefrontal.rs"]
mod consent_requester_prefrontal;
#[path = "../tests/support/mod.rs"]
mod support;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(
        args.is_empty() || args == ["--check"],
        "usage: generate_consent_requester_prefrontal_vectors [--check]"
    );
    let check = !args.is_empty();
    let count = consent_requester_prefrontal::write_or_check(check).await;
    println!(
        "{} {count} {} files from the Agent Coordination consent handler",
        if check { "Checked" } else { "Generated" },
        consent_requester_prefrontal::CORPUS
    );
}
