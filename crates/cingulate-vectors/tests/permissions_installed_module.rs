#[path = "support/permissions_deny_revoke.rs"]
mod deny_revoke;
#[path = "support/permissions_installed_module.rs"]
mod installed_module;
#[path = "support/permissions.rs"]
mod served_permissions;

use std::{fs, sync::Arc};

use serde_json::{json, Value};
use subc_client_rs::test_support::{ModuleHarness, OperatorAnswer};

use installed_module::{GuardRuntime, ALLOW_ID, CORPUS, DENY_ID, MODULE};
use served_permissions::{DurableFixture, RoutedPermissions};

#[tokio::test]
async fn installed_module_vectors_regenerate_byte_for_byte() {
    let root = installed_module::corpus();
    let generated = installed_module::generate().await;
    installed_module::assert_corpus_coverage(&root, &generated);
    for (name, bytes) in generated {
        assert_eq!(
            fs::read(root.join(&name)).unwrap(),
            bytes,
            "corpus vector differs: {name}"
        );
    }
}

fn read_json(name: &str) -> Value {
    serde_json::from_slice(&fs::read(installed_module::corpus().join(name)).unwrap()).unwrap()
}

#[tokio::test]
async fn checked_in_samples_replay_through_the_real_handler() {
    let provider_list = read_json("provider-list.json");
    let provider_rows = provider_list["calls"][0]["reply"]["grants"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(provider_rows, installed_module::rows());
    assert_eq!(provider_list["calls"][1]["reply"]["grants"], json!([]));

    let list_all = read_json("list-all.json");
    assert_eq!(list_all["tag"], json!(CORPUS));
    let grants = list_all["reply"]["modules"][0]["grants"]
        .as_array()
        .unwrap();
    assert_eq!(grants.len(), 2);
    assert_eq!(
        grants[0]["holder"],
        json!({"kind": "installed_module", "module_id": "key-guard"})
    );
    assert_eq!(
        grants[1]["holder"],
        json!({"kind": "installed_module", "module_id": "key-guard", "label": "Key Guard"})
    );
    assert!(grants.iter().all(|row| row.get("agent_id").is_none()));
    assert_eq!(list_all["reply"]["modules"][0]["module"], json!(MODULE));

    let filtered = read_json("list-all-agent-filtered.json");
    assert_eq!(filtered["reply"]["modules"][0]["grants"], json!([]));

    let allow_removal = read_json("revoke-allow.json");
    assert_eq!(allow_removal["request"]["id"], json!(ALLOW_ID));
    assert_eq!(allow_removal["reply"], json!({"outcome": "revoked"}));

    let deny_removal = read_json("revoke-deny.json");
    assert_eq!(deny_removal["request"]["id"], json!(DENY_ID));
    assert_eq!(deny_removal["reply"], json!({"outcome": "revoked"}));
    assert!(deny_removal["operator_confirm"]["summary"]
        .as_str()
        .unwrap()
        .contains("Key Guard (key-guard)"));

    replay_lists(provider_rows.clone(), &list_all).await;
    replay_lists(provider_rows.clone(), &filtered).await;
    replay_revoke(provider_rows.clone(), &allow_removal).await;
    replay_revoke(provider_rows, &deny_removal).await;
}

async fn new_harness(
    provider_rows: &[Value],
) -> (DurableFixture, ModuleHarness, Arc<GuardRuntime>) {
    let guard = Arc::new(GuardRuntime::new(provider_rows.to_vec()));
    let fixture = DurableFixture::open(guard.clone(), false).await;
    let daemon = ModuleHarness::start(
        |_| RoutedPermissions(fixture.handler.clone()),
        [OperatorAnswer::Confirmed],
    )
    .await;
    (fixture, daemon, guard)
}

async fn replay_lists(provider_rows: Vec<Value>, recorded: &Value) {
    let (_fixture, mut daemon, guard) = new_harness(&provider_rows).await;
    let bind = installed_module::phone_route_bind();
    assert_eq!(installed_module::route_sample(&bind), recorded["route"]);
    let handle = daemon.bind_route(bind).await;
    let list =
        installed_module::list_on_daemon(&mut daemon, handle, recorded["request"].clone()).await;
    assert_eq!(list, recorded["reply"]);
    daemon.shutdown().await;
    assert!(daemon.confirm_requests().next().is_none());
    assert_eq!(json!(guard.recorded_calls()), recorded["provider_calls"]);
}

async fn replay_revoke(provider_rows: Vec<Value>, recorded: &Value) {
    let (_fixture, mut daemon, guard) = new_harness(&provider_rows).await;
    let bind = installed_module::phone_route_bind();
    assert_eq!(installed_module::route_sample(&bind), recorded["route"]);
    let handle = daemon.bind_route(bind).await;
    let reply =
        served_permissions::request_revoke(&mut daemon, handle, recorded["request"].clone())
            .await
            .unwrap();
    assert_eq!(reply, recorded["reply"]);
    assert_eq!(
        installed_module::confirm_frame(&daemon),
        recorded["operator_confirm"]
    );

    let list_after = installed_module::list_on_daemon(&mut daemon, handle, json!({})).await;
    assert_eq!(list_after, recorded["list_after"]);

    daemon.shutdown().await;
    assert_eq!(json!(guard.recorded_calls()), recorded["provider_calls"]);
}
