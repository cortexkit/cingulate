#[path = "support/permissions_deny_revoke.rs"]
mod deny_revoke;
#[path = "support/permissions_no_bus.rs"]
mod no_bus;
#[path = "support/permissions.rs"]
mod served_permissions;

use std::{fs, sync::Arc, time::Duration};

use no_bus::{cases, DENY_ID, ID, MESSAGE, MODULE};
use serde_json::{json, Value};
use served_permissions::{call, catalog_module, phone, DurableFixture, Runtime, NOW_MS};

#[tokio::test]
async fn no_bus_vectors_match_the_real_handler() {
    let root = no_bus::corpus();
    for (name, generated) in no_bus::generate().await {
        assert_eq!(fs::read(root.join(name)).unwrap(), generated, "{name}");
    }
}

fn assert_nothing_stored_or_published(case: &Value) {
    assert_eq!(case["outbox_revokes"], 0);
    assert_eq!(case["published"], json!([]));
}

#[tokio::test]
async fn complete_no_bus_uses_the_direct_path_without_an_outbox() {
    let cases = cases().await;
    for name in [
        "not-ready-single",
        "not-ready-targets",
        "ready-single",
        "ready-targets",
        "lost-reply-single",
        "lost-reply-targets",
        "save-unconfirmed-single",
        "save-unconfirmed-targets",
        "invalid-save-unconfirmed",
        "all-computers",
        "deny-single",
        "deny-targets",
    ] {
        assert_nothing_stored_or_published(&cases[name]);
    }

    for name in ["not-ready-single", "not-ready-targets"] {
        let case = &cases[name];
        assert_eq!(case["operator_confirm"], Value::Null, "{name}");
        assert_eq!(case["provider_calls"], json!([]), "{name}");
        if name.ends_with("targets") {
            assert_eq!(case["reply"]["results"][0]["outcome"], "module_unreachable");
        } else {
            assert_eq!(case["reply"]["outcome"], "module_unreachable");
        }
    }
    assert_eq!(cases["ready-single"]["reply"]["outcome"], "revoked");
    assert_eq!(
        cases["ready-targets"]["reply"]["results"][0]["outcome"],
        "revoked"
    );
    for name in ["lost-reply-single", "lost-reply-targets"] {
        let reply = &cases[name]["reply"];
        let outcome = if name.ends_with("targets") {
            &reply["results"][0]["outcome"]
        } else {
            &reply["outcome"]
        };
        assert_eq!(outcome, "module_unreachable", "{name}");
    }
    assert_eq!(
        cases["save-unconfirmed-single"]["reply"],
        json!({"outcome":"pending","message":MESSAGE})
    );
    assert_eq!(
        cases["save-unconfirmed-targets"]["reply"]["results"][0],
        json!({"module":MODULE,"id":ID,"outcome":"pending","message":MESSAGE})
    );
    assert_eq!(
        cases["invalid-save-unconfirmed"]["reply"]["outcome"],
        "module_unreachable"
    );

    for name in ["deny-single", "deny-targets"] {
        let case = &cases[name];
        assert_eq!(case["operator_confirm"]["operation"], "permissions.unblock");
        assert!(case["provider_calls"]
            .as_array()
            .unwrap()
            .iter()
            .any(|call| call["method"] == "permissions.revoke"));
    }
    assert_eq!(cases["deny-single"]["request"]["id"], DENY_ID);
    let all = &cases["all-computers"];
    assert_eq!(all["operator_confirm"], Value::Null);
    assert_eq!(all["provider_calls"], json!([]));
    assert_eq!(all["reply"]["results"][0]["outcome"], "refused");
    assert_eq!(all["reply"]["results"][0]["code"], "scope_unsupported");
}

#[tokio::test]
async fn catalog_completeness_and_bus_presence_gate_durable_delivery() {
    let cases = cases().await;
    for name in ["incomplete-single", "incomplete-targets"] {
        let case = &cases[name];
        assert_eq!(case["error"]["code"], "permissions_unavailable", "{name}");
        assert_eq!(case["operator_confirm"], Value::Null, "{name}");
        assert_eq!(case["provider_calls"], json!([]), "{name}");
        assert_nothing_stored_or_published(case);
    }
    // A holder without the durable declaration does not depend on the bus and
    // continues even while the rest of the catalog is still being populated.
    let ordinary = &cases["incomplete-non-durable"];
    assert_eq!(ordinary["reply"]["outcome"], "revoked");
    assert_nothing_stored_or_published(ordinary);

    // A missing completeness marker indicates an older catalog response, not
    // proof that the bus is absent.
    let older = &cases["complete-missing"];
    assert!(older["catalog"].get("catalog_complete").is_none());
    assert_eq!(older["reply"]["outcome"], "pending");
    assert_eq!(older["outbox_revokes"], 1);
    assert_eq!(older["published"].as_array().unwrap().len(), 1);

    // A listed bus counts even while it is stopped or starting.
    let listed = &cases["bus-listed-not-ready"];
    assert_eq!(listed["catalog"]["modules"][1]["module_id"], "ckbus");
    assert_eq!(listed["catalog"]["modules"][1]["ready"], false);
    assert_eq!(listed["reply"]["outcome"], "pending");
    assert_eq!(listed["outbox_revokes"], 1);
    assert_eq!(listed["published"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn earlier_pending_revoke_survives_no_bus_and_publishes_when_bus_starts() {
    let mut runtime = Runtime::new(vec![no_bus::holder(true)]);
    runtime.catalog_complete = Some(true);
    let runtime = Arc::new(runtime);
    let fixture = DurableFixture::open(runtime, false).await;
    fixture.sql().execute(
        "INSERT INTO grant_revokes(revoke_id,module,grant_id,granted_at_ms,requested_at_ms,last_published_at_ms) \
         VALUES ('rvk_older',?1,?2,1000000,?3,NULL)",
        (MODULE, ID, NOW_MS - 1_000),
    ).unwrap();

    let inventory = call(
        &fixture.handler,
        &phone(),
        "permissions.list_all",
        json!({}),
    )
    .await
    .unwrap();
    let row = inventory["modules"][0]["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == ID)
        .unwrap();
    assert_eq!(
        row["revoke_pending"],
        json!({"requested_at_ms":NOW_MS - 1_000})
    );
    assert!(fixture.publisher.calls.lock().unwrap().is_empty());

    let with_bus = Arc::new(Runtime::new(vec![
        no_bus::holder(true),
        catalog_module("ckbus", None),
    ]));
    fixture.handler.set_permissions_runtime(with_bus);
    fixture.handler.start_grant_revoke_tasks_for_test();
    tokio::time::timeout(Duration::from_secs(5), async {
        while fixture.publisher.calls.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the existing outbox row publishes when the bus task starts");
    let published = fixture.publisher.calls.lock().unwrap();
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].revoke_id, "rvk_older");
    assert_eq!(published[0].grant_id, ID);
}
