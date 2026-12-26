//! Served samples for `servedAtMs` on cards served to apps that declare the
//! `served-time` client feature, recorded from the real handler while its
//! clock moves between calls.

use std::{collections::BTreeMap, time::Duration};

use ck_cingulate::{Handler, Stamp};
use serde_json::{json, Value};
use subc_client_rs::{HandlerOutcome, RouteBindRequest, RouteHandle};
use subc_protocol::{
    scope::{ScopeAttributes, ScopeKind, ScopeStamp},
    BindIdentity, Principal, RouteTarget,
};

use crate::{
    support::{answer_routes, app_body, owner, Fixture, NOW},
    watch_pending::{Watch, INSTANCE},
};

pub const CORPUS: &str = "served-time-v1";
pub const FEATURE: &str = "served-time";

fn phone_stamp() -> Stamp {
    Stamp::from_bind(&answer_routes::phone_bind())
}

/// An Agent Foundational Toolkit (`reserved:aft`) head session scope owned by
/// prefrontal, so a `tool_permission` ask lands directly on the user (phone)
/// leg and the filing stamp can read it back.
fn tool_filer() -> Stamp {
    let scope = ScopeStamp::new(
        Principal::Reserved {
            module_id: "prefrontal".into(),
        },
        "served-time-head",
        1,
        ScopeKind::Head,
    )
    .with_owner_authorized(true)
    .with_attributes(ScopeAttributes::new().with_agent_id(Some("agent-alf".into())));
    Stamp::from_bind(
        &RouteBindRequest::new(
            RouteHandle::detached(1, 1),
            RouteTarget::ManagementSurface {
                module_id: "cingulate".into(),
            },
            BindIdentity::new("aft", "served-time-filer"),
        )
        .with_principal(Principal::Reserved {
            module_id: "aft".into(),
        })
        .with_scope(scope),
    )
}

fn tool_filing() -> Value {
    json!({
        "kind": "tool_permission",
        "call_key": "served-time-read-inventory",
        "tool": "read",
        "operation": "read",
        "paths": ["/example/orchard/inventory.txt"],
        "pattern": "/example/orchard/inventory.txt",
        "reason": "Read the garden inventory.",
        "args_hash": "example-hash"
    })
}

fn exchange(route: &str, method: &str, params: Value, reply: Value) -> Value {
    json!({"route": route, "method": method, "params": params, "reply": reply})
}

async fn call(handler: &Handler, stamp: &Stamp, route: &str, method: &str, params: Value) -> Value {
    let request = serde_json::to_vec(&json!({"method": method, "params": params})).unwrap();
    let outcome = tokio::time::timeout(
        Duration::from_secs(5),
        handler.handle_stamped(stamp, &request),
    )
    .await
    .unwrap_or_else(|_| panic!("{method}: handler did not answer within 5 s"));
    let reply = match outcome {
        HandlerOutcome::Response(bytes) => serde_json::from_slice(&bytes).unwrap(),
        // Keep only the code and message in these samples; the frame can also have a detail.
        HandlerOutcome::Error { code, message }
        | HandlerOutcome::ErrorWithDetail { code, message, .. } => {
            json!({"error": {"code": code, "message": message}})
        }
        other => panic!("{method}: unexpected outcome {other:?}"),
    };
    exchange(route, method, params, reply)
}

fn result(case: &Value) -> &Value {
    case["reply"]
        .get("result")
        .unwrap_or_else(|| panic!("expected result in {case}"))
}

fn contains_key(value: &Value, key: &str) -> bool {
    match value {
        Value::Object(map) => {
            map.contains_key(key) || map.values().any(|inner| contains_key(inner, key))
        }
        Value::Array(items) => items.iter().any(|inner| contains_key(inner, key)),
        _ => false,
    }
}

fn without_served_at(mut card: Value) -> Value {
    card.as_object_mut()
        .expect("phone card object")
        .remove("servedAtMs");
    card
}

async fn walkthrough(kind: &str) -> Value {
    let fixture = Fixture::open(None).await;
    fixture.pin_store_instance(INSTANCE);
    let phone = phone_stamp();
    let (filer, body, allow) = if kind == "consent" {
        let mut body = app_body();
        body["expires_in_ms"] = json!(600_000);
        (owner(), body, "allow_once")
    } else {
        (tool_filer(), tool_filing(), "allow_once")
    };

    // Open the watch before filing so the card's creation arrives as a changed item.
    fixture.clock.set(NOW);
    let mut watch = Watch::open(
        &fixture.handler,
        &phone,
        json!({"clientFeatures": [FEATURE]}),
    );
    assert_eq!(watch.next_value().await, json!({"type":"reread"}));

    let filed = call(
        &fixture.handler,
        &filer,
        "requester",
        "consent.request",
        body,
    )
    .await;
    let id = result(&filed)["elicitation_id"]
        .as_str()
        .expect("elicitation id")
        .to_owned();
    // Read the item while the clock still reads the filing time, so the sample
    // does not depend on which task runs first after the commit.
    let watch_item = watch.next_value().await;
    assert_eq!(watch_item["type"], "changed");
    assert_eq!(watch_item["card"]["elicitationId"], id);
    assert_eq!(watch_item["card"]["servedAtMs"], json!(NOW));
    watch.unsubscribe();
    assert!(matches!(watch.outcome().await, HandlerOutcome::Streamed));

    fixture.clock.set(NOW + 5_000);
    let list = call(
        &fixture.handler,
        &phone,
        "phone",
        "consent.list_pending",
        json!({"clientFeatures": [FEATURE]}),
    )
    .await;
    assert_eq!(result(&list)["records"].as_array().unwrap().len(), 1);
    assert_eq!(
        result(&list)["records"][0]["servedAtMs"],
        json!(NOW + 5_000)
    );

    // Declaring the feature marks the revision, so a list cached without the
    // time isn't reported as unchanged. The time itself never changes it.
    let plain_list = call(
        &fixture.handler,
        &phone,
        "phone",
        "consent.list_pending",
        json!({}),
    )
    .await;
    let plain_revision = result(&plain_list)["revision"].clone();
    assert_eq!(
        result(&list)["revision"],
        json!(format!("{}:served-time", plain_revision.as_str().unwrap()))
    );
    assert_eq!(
        without_served_at(result(&list)["records"][0].clone()),
        result(&plain_list)["records"][0]
    );
    let revision = result(&list)["revision"].clone();
    let unchanged_featured = call(
        &fixture.handler,
        &phone,
        "phone",
        "consent.list_pending",
        json!({"if_revision": revision, "clientFeatures": [FEATURE]}),
    )
    .await;
    let unchanged_plain = call(
        &fixture.handler,
        &phone,
        "phone",
        "consent.list_pending",
        json!({"if_revision": plain_revision}),
    )
    .await;
    assert_eq!(
        result(&unchanged_plain),
        &json!({"unchanged": true, "revision": plain_revision})
    );
    assert_eq!(
        result(&unchanged_featured),
        &json!({"unchanged": true, "revision": revision})
    );

    fixture.clock.set(NOW + 10_000);
    let get = call(
        &fixture.handler,
        &phone,
        "phone",
        "consent.get",
        json!({"elicitationId": id, "clientFeatures": [FEATURE]}),
    )
    .await;
    assert_eq!(result(&get)["servedAtMs"], json!(NOW + 10_000));
    assert_eq!(
        without_served_at(watch_item["card"].clone()),
        without_served_at(result(&get).clone()),
        "watch card and consent.get carry the same pending card"
    );

    fixture.clock.set(NOW + 12_000);
    let get_without_feature = call(
        &fixture.handler,
        &phone,
        "phone",
        "consent.get",
        json!({"elicitationId": id}),
    )
    .await;
    assert!(!contains_key(result(&get_without_feature), "servedAtMs"));
    assert_eq!(
        result(&get_without_feature),
        &without_served_at(result(&get).clone())
    );

    // The filing module's own read carries the feature in clientFeatures to
    // show that requester reads ignore it and keep every byte.
    fixture.clock.set(NOW + 15_000);
    let requester_get = call(
        &fixture.handler,
        &filer,
        "requester",
        "consent.get",
        json!({"elicitation_id": id, "clientFeatures": [FEATURE]}),
    )
    .await;
    let plain_requester_get = call(
        &fixture.handler,
        &filer,
        "requester",
        "consent.get",
        json!({"elicitation_id": id}),
    )
    .await;
    assert_eq!(result(&requester_get), result(&plain_requester_get));
    assert!(!contains_key(result(&requester_get), "servedAtMs"));

    fixture.clock.set(NOW + 20_000);
    let answer = call(
        &fixture.handler,
        &phone,
        "phone",
        "consent.answer",
        json!({"elicitationId": id, "choiceId": allow, "clientFeatures": [FEATURE]}),
    )
    .await;
    assert_eq!(result(&answer)["ok"], true);
    assert_eq!(result(&answer)["alreadyAnswered"], false);
    assert_eq!(result(&answer)["elicitation"]["state"], "answered");
    assert_eq!(
        result(&answer)["elicitation"]["servedAtMs"],
        json!(NOW + 20_000)
    );

    // consent.await is a requester read too, even on a settled card.
    fixture.clock.set(NOW + 22_000);
    let requester_await = call(
        &fixture.handler,
        &filer,
        "requester",
        "consent.await",
        json!({"elicitation_id": id, "timeout_ms": 0, "clientFeatures": [FEATURE]}),
    )
    .await;
    let plain_requester_await = call(
        &fixture.handler,
        &filer,
        "requester",
        "consent.await",
        json!({"elicitation_id": id, "timeout_ms": 0}),
    )
    .await;
    assert_eq!(result(&requester_await), result(&plain_requester_await));
    assert!(!contains_key(result(&requester_await), "servedAtMs"));

    let already_answered = if kind == "consent" {
        fixture.clock.set(NOW + 25_000);
        let already = call(
            &fixture.handler,
            &phone,
            "phone",
            "consent.answer",
            json!({"elicitationId": id, "choiceId": allow, "clientFeatures": [FEATURE]}),
        )
        .await;
        assert_eq!(result(&already)["ok"], true);
        assert_eq!(result(&already)["alreadyAnswered"], true);
        assert_eq!(
            result(&already)["elicitation"]["servedAtMs"],
            json!(NOW + 25_000)
        );
        Some(already)
    } else {
        None
    };

    fixture.clock.set(NOW + 30_000);
    let conflict = call(
        &fixture.handler,
        &phone,
        "phone",
        "consent.answer",
        json!({"elicitationId": id, "choiceId": "deny", "clientFeatures": [FEATURE]}),
    )
    .await;
    assert_eq!(result(&conflict)["ok"], false);
    assert_eq!(result(&conflict)["code"], "conflict");
    assert_eq!(
        result(&conflict)["elicitation"]["servedAtMs"],
        json!(NOW + 30_000)
    );

    let mut record = json!({
        "file": filed,
        "list": list,
        "get": get,
        "watch_item": watch_item,
        "get_without_feature": get_without_feature,
        "requester_get": requester_get,
        "answer": answer,
        "requester_await": requester_await,
        "conflict": conflict,
    });
    if let Some(already) = already_answered {
        record["already_answered"] = already;
    }
    record
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    [
        ("phone-consent.json", walkthrough("consent").await),
        (
            "phone-tool-permission.json",
            walkthrough("tool_permission").await,
        ),
    ]
    .into_iter()
    .map(|(name, value)| {
        let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
        bytes.push(b'\n');
        (name.into(), bytes)
    })
    .collect()
}
