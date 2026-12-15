#[path = "support/flow_entry_statements.rs"]
mod flow_entry_statements;
#[path = "support/flow_secrets.rs"]
mod flow_secrets;
#[allow(dead_code)]
#[path = "support/phone.rs"]
mod phone;
#[path = "support/secret_use.rs"]
mod secret_use;
mod support;
#[allow(dead_code)]
#[path = "support/watch_pending.rs"]
mod watch_pending;

use serde_json::json;

#[tokio::test]
async fn flow_install_entry_statements_vectors_match_real_handler() {
    let manifest = serde_json::to_value(ck_cingulate::manifest()).unwrap();
    assert!(manifest["capabilities"]["provides"]
        .as_array()
        .unwrap()
        .contains(&json!("flow-install-entry-statements/v1")));
    flow_entry_statements::check(flow_entry_statements::generate().await);
}
