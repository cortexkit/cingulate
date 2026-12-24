#[allow(dead_code)]
#[path = "../tests/support/list_signature.rs"]
mod list_signature;
#[path = "../tests/support/permissions_sign.rs"]
mod permissions_sign;
#[path = "../tests/support/mod.rs"]
mod support;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    list_signature::write_or_check(permissions_sign::CORPUS, permissions_sign::generate().await);
}
