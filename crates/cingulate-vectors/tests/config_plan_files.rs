#[path = "support/config_plan.rs"]
mod config_plan;
#[path = "support/config_plan_desktop.rs"]
mod config_plan_desktop;
#[path = "support/config_plan_files.rs"]
mod config_plan_files;
#[path = "support/config_plan_local.rs"]
#[allow(dead_code)]
mod config_plan_local;
#[path = "support/phone.rs"]
#[allow(dead_code)]
mod phone;
mod support;
#[path = "support/watch_pending.rs"]
#[allow(dead_code)]
mod watch_pending;

use config_plan_files::{answer, card, filing, open, operator_reads, routes, PREDATES, SHOWS};
use serde_json::{json, Value};

#[tokio::test]
async fn config_plan_files_served_vectors_and_checksums() {
    let root = support::corpus(config_plan_files::CORPUS);
    for (name, bytes) in config_plan_files::generate(&root).await {
        assert_eq!(std::fs::read(root.join(&name)).unwrap(), bytes, "{name}");
    }
}

/// An app that doesn't declare the feature must learn that something is
/// missing, on every read, without seeing the members themselves.
#[tokio::test]
async fn members_are_named_but_not_served_to_an_app_without_the_feature() {
    let mut params = filing();
    params["config_plan"]
        .as_object_mut()
        .unwrap()
        .remove("safety_level");
    params["config_plan"]["other_sections"] = json!({"future":{"example":true}});
    let mut expected = params["config_plan"].clone();
    for member in ["files", "replaces_unreadable_settings"] {
        expected.as_object_mut().unwrap().remove(member);
    }
    expected["other_sections"]["not_shown"] = json!(["files", "replaces_unreadable_settings"]);
    let (f, _, id) = open(params.clone()).await;
    for (route, stamp) in routes() {
        for (features, plan) in [(PREDATES, &expected), (SHOWS, &params["config_plan"])] {
            let reads = operator_reads(&f, &stamp, &id, features).await;
            for read in reads.as_array().unwrap() {
                assert_eq!(&card(read)["configPlan"], plan, "{route} {features:?}");
            }
        }
        // The feature adds to `config-plan`; it doesn't replace it.
        let listed = f
            .ok(
                &stamp,
                "consent.list_pending",
                json!({"clientFeatures":["config-plan-files"]}),
            )
            .await;
        assert_eq!(listed["records"], json!([]));
    }
}

#[tokio::test]
async fn approving_needs_the_feature_and_declining_does_not() {
    for member in ["files", "safety_level", "replaces_unreadable_settings"] {
        for (route, stamp) in routes() {
            let mut params = config_plan_files::only(member);
            params["config_plan"]["changes"] = filing()["config_plan"]["changes"].clone();
            // With a required presence check, the refusal must come before the
            // person is asked to verify.
            params["require_presence"] = json!(true);
            let (f, _, id) = open(params).await;
            let refusal = f
                .call(
                    &stamp,
                    "consent.answer",
                    answer(&id, "approve", route, PREDATES),
                )
                .await
                .unwrap_err();
            assert_eq!(
                refusal,
                json!({"code":"elicitation_invalid_choice","message":"approving this config_plan requires clientFeatures config-plan-files; without it the card is Decline-only"}),
                "{route} {member}"
            );
            let record = f.stored_record(&id);
            assert_eq!(record.state, cingulate_store::State::Pending);
            assert_eq!(record.answer_seq, Some(0));
            let declined = f
                .ok(
                    &stamp,
                    "consent.answer",
                    json!({"elicitationId":id,"choiceId":"decline","clientFeatures":PREDATES}),
                )
                .await;
            assert_eq!(declined["ok"], true);
        }
    }
}

/// The reply to a late, conflicting answer carries the card too.
#[tokio::test]
async fn an_answered_card_is_still_reduced_for_an_app_without_the_feature() {
    let (f, _, id) = open(filing()).await;
    let phone = config_plan::phone();
    f.ok(
        &phone,
        "consent.answer",
        answer(&id, "approve", "phone", SHOWS),
    )
    .await;
    let desktop = config_plan_desktop::local_desktop();
    let decline = |features: &[&str]| json!({"elicitationId":id,"choiceId":"decline","clientFeatures":features});
    let conflict = f.ok(&desktop, "consent.answer", decline(PREDATES)).await;
    assert_eq!(conflict["code"], "conflict");
    let plan = &conflict["elicitation"]["configPlan"];
    assert!(plan.get("files").is_none());
    assert_eq!(
        plan["other_sections"]["not_shown"],
        json!(["files", "safety_level", "replaces_unreadable_settings"])
    );
    let conflict = f.ok(&desktop, "consent.answer", decline(SHOWS)).await;
    assert_eq!(
        conflict["elicitation"]["configPlan"],
        filing()["config_plan"]
    );
}

#[tokio::test]
async fn a_cached_list_is_not_shared_between_the_two_readers() {
    let (f, _, _) = open(filing()).await;
    for (route, stamp) in routes() {
        let list = |features: &'static [&'static str], revision: Value| {
            let params = json!({"clientFeatures":features,"if_revision":revision});
            let (f, stamp) = (&f, &stamp);
            async move { f.ok(stamp, "consent.list_pending", params).await }
        };
        // An app that can't show settings cards gets none. Once it can, its old
        // list must not count as current.
        let without = list(&[], Value::Null).await;
        assert_eq!(without["records"], json!([]), "{route}");
        let before = list(PREDATES, without["revision"].clone()).await;
        assert_eq!(
            before["records"].as_array().map(Vec::len),
            Some(1),
            "{route}"
        );
        let updated = list(SHOWS, before["revision"].clone()).await;
        assert_eq!(
            updated["records"][0]["configPlan"],
            filing()["config_plan"],
            "{route}"
        );
        assert_eq!(
            list(SHOWS, updated["revision"].clone()).await["unchanged"],
            true
        );
        assert!(list(PREDATES, updated["revision"].clone())
            .await
            .get("records")
            .is_some());
    }
}

#[tokio::test]
async fn a_card_without_the_members_is_the_same_for_both_readers() {
    let (f, _, id) = open(config_plan_local::filing()).await;
    for (route, stamp) in routes() {
        let old = operator_reads(&f, &stamp, &id, PREDATES).await;
        let new = operator_reads(&f, &stamp, &id, SHOWS).await;
        for (old, new) in old.as_array().unwrap().iter().zip(new.as_array().unwrap()) {
            assert_eq!(card(old), card(new), "{route}");
            assert_eq!(
                card(old)["configPlan"],
                config_plan_local::filing()["config_plan"]
            );
        }
    }
    let approved = f
        .ok(
            &config_plan::phone(),
            "consent.answer",
            answer(&id, "approve", "phone", PREDATES),
        )
        .await;
    assert_eq!(approved["ok"], true);
}

#[tokio::test]
async fn repeating_a_filing_compares_the_new_members() {
    let mut params = filing();
    params["dedup_key"] = json!("example-key");
    let (f, _, first) = open(params.clone()).await;
    let filer = config_plan::filer();
    assert_eq!(f.request(&filer, params.clone()).await, first);
    let mut current = first;
    for (pointer, value) in [
        ("/config_plan/files/0/operation", json!("adopt")),
        ("/config_plan/safety_level/old", json!("custom")),
        (
            "/config_plan/replaces_unreadable_settings/message",
            json!("another reason"),
        ),
    ] {
        *params.pointer_mut(pointer).unwrap() = value;
        let next = f.request(&filer, params.clone()).await;
        assert_ne!(next, current, "{pointer}");
        assert_eq!(
            f.stored_record(&current).state,
            cingulate_store::State::Withdrawn
        );
        assert_eq!(f.request(&filer, params.clone()).await, next);
        current = next;
    }
}
