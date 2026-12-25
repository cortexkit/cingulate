#[path = "../tests/support/flow_install_grants.rs"]
mod flow_install_grants;
#[allow(dead_code)]
#[path = "../tests/support/grant_card.rs"]
mod grant_card;
#[allow(dead_code)]
#[path = "../tests/support/grant_card_v2.rs"]
mod grant_card_v2;
#[allow(dead_code)]
#[path = "../tests/support/list_signature.rs"]
mod list_signature;
#[allow(dead_code)]
#[path = "../tests/support/phone.rs"]
mod phone;
#[path = "../tests/support/mod.rs"]
mod support;
#[allow(dead_code)]
#[path = "../tests/support/watch_pending.rs"]
mod watch_pending;

#[tokio::main]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(args.is_empty() || args == ["--check"]);
    let files = flow_install_grants::generate().await;
    let count = files.len();
    if args.is_empty() {
        let root = support::corpus(flow_install_grants::CORPUS);
        std::fs::create_dir_all(&root).unwrap();
        for (name, bytes) in files {
            if name != "README.md" {
                std::fs::write(root.join(name), bytes).unwrap();
            }
        }
        println!("Generated {count} automation install grant files");
    } else {
        flow_install_grants::check(&files);
        println!("Checked {count} automation install grant files");
    }
}
