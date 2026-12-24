#[path = "../tests/support/permissions_deny_revoke.rs"]
mod deny_revoke;
#[path = "../tests/support/permissions_installed_module.rs"]
mod installed_module;
#[path = "../tests/support/permissions.rs"]
mod served_permissions;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(
        args.is_empty() || args == ["--check"],
        "usage: generate_permissions_installed_module_vectors [--check]"
    );
    let check = !args.is_empty();
    let count = installed_module::write_or_check(check).await;
    println!(
        "{} {count} installed-module permission vector files",
        if check { "Checked" } else { "Generated" }
    );
}
