#[path = "../tests/support/secret_use.rs"]
mod secret_use;
#[path = "../tests/support/secret_use_envelope.rs"]
mod secret_use_envelope;
#[path = "../tests/support/mod.rs"]
mod support;

#[tokio::main]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(args.is_empty() || args == ["--check"]);
    let files = secret_use_envelope::generate_envelope().await;
    secret_use_envelope::finish_corpus(
        secret_use_envelope::ENVELOPE_CORPUS,
        files,
        args == ["--check"],
    );
}
