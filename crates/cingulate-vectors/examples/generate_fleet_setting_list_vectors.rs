#[path = "../tests/support/fleet_setting_list.rs"]
mod fleet_setting_list;
#[allow(dead_code)]
#[path = "../tests/support/fleet_setting_publish.rs"]
mod fleet_setting_publish;
#[allow(dead_code)]
#[path = "../tests/support/list_signature.rs"]
mod list_signature;
#[path = "../tests/support/mod.rs"]
mod support;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    list_signature::write_or_check(
        fleet_setting_list::CORPUS,
        fleet_setting_list::generate().await,
    );
}
