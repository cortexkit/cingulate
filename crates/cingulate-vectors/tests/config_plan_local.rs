#[path = "support/config_plan.rs"]
mod config_plan;
#[path = "support/config_plan_desktop.rs"]
mod config_plan_desktop;
#[path = "support/config_plan_local.rs"]
mod config_plan_local;
#[path = "support/phone.rs"]
#[allow(dead_code)]
mod phone;
mod support;
#[path = "support/watch_pending.rs"]
#[allow(dead_code)]
mod watch_pending;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Value};

#[tokio::test]
async fn config_plan_local_served_vectors_and_checksums() {
    let root = support::corpus(config_plan_local::CORPUS);
    for (name, bytes) in config_plan_local::generate(&root).await {
        assert_eq!(std::fs::read(root.join(&name)).unwrap(), bytes, "{name}");
    }
}

fn operator_card(read: &Value) -> Value {
    match read["method"].as_str().unwrap() {
        "consent.list_pending" => read["reply"]["result"]["records"][0].clone(),
        "consent.get" => read["reply"]["result"].clone(),
        "consent.watch_pending" => read["item"]["card"].clone(),
        method => panic!("unexpected operator read: {method}"),
    }
}

#[tokio::test]
async fn config_plan_dedup_key_is_served_only_as_repeat_metadata() {
    let sample = config_plan_local::dedup_key_case().await;
    assert_eq!(
        sample["filing"]["params"]["dedup_key"],
        config_plan_local::DEDUP_KEY
    );
    assert_eq!(sample["repeat"]["reply"], sample["filing"]["reply"]);
    let id = sample["filing"]["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap();
    assert_eq!(sample["repeat"]["reply"]["result"]["elicitation_id"], id);

    // A fresh fixture gives the unkeyed control the same id and timestamps.
    // Every projection must differ only by the repeat key's top-level member.
    let control = support::Fixture::open(None).await;
    control.pin_store_instance(watch_pending::INSTANCE);
    let control_id = control
        .request(&config_plan::filer(), config_plan_local::filing())
        .await;
    assert_eq!(control_id, id);
    let unkeyed = config_plan_local::pending_operator_reads(&control, &control_id).await;
    let keyed = sample["operator_reads"].as_array().unwrap();
    let unkeyed = unkeyed.as_array().unwrap();
    assert_eq!(keyed.len(), 9);
    assert_eq!(unkeyed.len(), keyed.len());
    for (keyed_read, unkeyed_read) in keyed.iter().zip(unkeyed) {
        assert_eq!(keyed_read["route"], unkeyed_read["route"]);
        assert_eq!(keyed_read["method"], unkeyed_read["method"]);
        let mut keyed_card = operator_card(keyed_read);
        let unkeyed_card = operator_card(unkeyed_read);
        assert_eq!(keyed_card["dedupKey"], config_plan_local::DEDUP_KEY);
        assert!(keyed_card["configPlan"].get("dedupKey").is_none());
        assert!(keyed_card["configPlan"].get("dedup_key").is_none());
        assert!(unkeyed_card.get("dedupKey").is_none());
        keyed_card.as_object_mut().unwrap().remove("dedupKey");
        assert_eq!(keyed_card, unkeyed_card);
    }

    let root = support::corpus(config_plan_local::CORPUS);
    let local_approve: Value =
        serde_json::from_slice(&std::fs::read(root.join("local-approve.json")).unwrap()).unwrap();
    assert_eq!(
        sample["answer"]["params"],
        local_approve["answer"]["params"]
    );
    let statement = URL_SAFE_NO_PAD
        .decode(sample["answer"]["params"]["statement"].as_str().unwrap())
        .unwrap();
    let statement: Value = serde_json::from_slice(&statement).unwrap();
    assert!(statement.get("dedupKey").is_none());
    assert!(statement.get("dedup_key").is_none());
    assert!(!statement.to_string().contains(config_plan_local::DEDUP_KEY));

    let mut answered = sample["answer"]["reply"]["result"]["elicitation"].clone();
    assert_eq!(answered["dedupKey"], config_plan_local::DEDUP_KEY);
    answered.as_object_mut().unwrap().remove("dedupKey");
    assert_eq!(
        answered,
        local_approve["answer"]["reply"]["result"]["elicitation"]
    );
}

#[tokio::test]
async fn config_plan_local_requires_verified_desktop_and_reader_feature() {
    let f = support::Fixture::open(None).await;
    let id = f
        .request(&config_plan::filer(), config_plan_local::filing())
        .await;
    let desktop = config_plan_desktop::local_desktop();
    let listed = f
        .ok(
            &desktop,
            "consent.list_pending",
            json!({"clientFeatures":["config-plan"]}),
        )
        .await;
    assert_eq!(listed["records"][0]["elicitationId"], id);
    let local = f.ok(&desktop, "consent.get", config_plan::get(&id)).await;
    assert_eq!(local["elicitationId"], id);
    assert!(local.get("binding").is_none());

    let mut unverified = desktop.clone();
    unverified.operator_app = None;
    unverified.operator_surface = false;
    let mut other_app = desktop.clone();
    other_app.operator_app = Some("other-desktop".into());
    let mut forged = config_plan_local::signed_answer(&id, "approve", true);
    forged["operator_app"] = json!("alfonso-desktop");
    let mut unsupported = config_plan_local::signed_answer(&id, "approve", true);
    unsupported["clientFeatures"] = json!(["config-plan-local/v1"]);
    for (stamp, params, code) in [
        (&unverified, forged.clone(), "elicitation_operator_required"),
        (&other_app, forged, "elicitation_config_plan_required"),
        (&desktop, unsupported, "elicitation_config_plan_required"),
    ] {
        let refusal = f.call(stamp, "consent.answer", params).await.unwrap_err();
        assert_eq!(refusal["code"], code);
        assert_eq!(f.stored_record(&id).state, cingulate_store::State::Pending);
    }
    let reply = f
        .ok(
            &desktop,
            "consent.answer",
            config_plan::answer(&id, "decline"),
        )
        .await;
    assert_eq!(reply["ok"], true);
    let record = f.stored_record(&id);
    assert_eq!(record.answered_choice_id.as_deref(), Some("decline"));
    assert!(record.statement.is_none());
}

#[tokio::test]
async fn config_plan_decline_checks_a_supplied_kind_on_both_routes() {
    for (stamp, expected) in [
        (
            config_plan_desktop::local_desktop(),
            "ck-config-consent-local/v1",
        ),
        (config_plan::phone(), "ck-config-consent/v3"),
    ] {
        let f = support::Fixture::open(None).await;
        let id = f
            .request(&config_plan::filer(), config_plan_local::filing())
            .await;
        let wrong_local = expected == "ck-config-consent/v3";
        let wrong_kind = config_plan::statement(&id, "decline", 0, wrong_local)["v"].clone();
        for content in [
            "not JSON".into(),
            r#"{"future":true}"#.into(),
            r#"{"v":1}"#.into(),
            format!(r#"["{expected}"]"#),
            format!(r#"{{"v":"{expected}","v":"{expected}"}}"#),
            json!({"v":wrong_kind}).to_string(),
        ] {
            let mut answer = config_plan::answer(&id, "decline");
            answer["statement"] = json!(URL_SAFE_NO_PAD.encode(content));
            let refusal = f.call(&stamp, "consent.answer", answer).await.unwrap_err();
            assert_eq!(refusal["code"], "elicitation_config_plan_required");
            assert!(refusal["message"].as_str().unwrap().ends_with(expected));
            assert_eq!(f.stored_record(&id).state, cingulate_store::State::Pending);
        }
    }
}
