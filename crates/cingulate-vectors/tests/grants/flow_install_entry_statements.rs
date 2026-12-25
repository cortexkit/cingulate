use crate::flow_entry_statements;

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
