use std::fs;

use cingulate_decode::AccessRequest;
use serde_json::{json, Value};

use crate::{
    folder_choice::{self, asker, assert_refusal, call, features, filing, routes},
    support::{corpus, Fixture},
};

#[tokio::test]
async fn folder_choice_samples_match_the_live_handler() {
    let root = corpus(folder_choice::CORPUS);
    for (name, bytes) in folder_choice::generate().await {
        assert_eq!(fs::read(root.join(&name)).unwrap(), bytes, "{name}");
    }
}

#[tokio::test]
async fn a_full_folder_option_replaces_the_covers_row_only_for_an_app_that_supports_it() {
    let f = Fixture::open_with_home("/Users/alice").await;
    let mut body = filing("long-suggestion");
    body["pattern"] = body["scopes"][0].clone();
    let filed = f.ok(&asker(), "consent.request", body).await;
    let id = &filed["elicitation_id"];
    let reader = &routes()[0].1;
    let plain = f
        .ok(reader, "consent.get", json!({"elicitationId":id}))
        .await;
    let choices = f
        .ok(
            reader,
            "consent.get",
            json!({"elicitationId":id,"clientFeatures":features()}),
        )
        .await;
    let plain_rows = plain["facts"].as_array().unwrap();
    assert!(plain_rows.iter().any(|row| row["label"] == "Covers"));
    assert!(choices["facts"]
        .as_array()
        .unwrap()
        .iter()
        .all(|row| row["label"] != "Covers"));
    assert_eq!(choices["options"][1]["id"], "allow_scope");
    assert_eq!(
        choices["options"][1]["folder"],
        "/Users/alice/Work/orchard/plans/2027/may/week-two-inventory-archive"
    );
    let malformed = json!(["folder-choice", true]);
    assert_eq!(
        f.ok(
            reader,
            "consent.get",
            json!({"elicitationId":id,"clientFeatures":malformed})
        )
        .await,
        plain,
    );
    let refused = f
        .ok(
            reader,
            "consent.answer",
            json!({"elicitationId":id,"clientFeatures":malformed,"choiceId":"allow_scope_2"}),
        )
        .await;
    assert_eq!(refused["code"], "elicitation_choice_not_offered");
    assert_eq!(refused["elicitation"], plain);
}

#[tokio::test]
async fn scoped_replays_keep_the_original_and_store_a_strict_legacy_request() {
    let mut f = Fixture::open_with_home("/Users/alice").await;
    let asker = asker();
    let body = filing("replayed");
    let filed = f.ok(&asker, "consent.request", body.clone()).await;
    let id = filed["elicitation_id"].as_str().unwrap();
    let raw: String = f
        .sql()
        .query_row(
            "SELECT record_json FROM access_asks WHERE elicitation_id=?1",
            [id],
            |row| row.get(0),
        )
        .unwrap();
    let stored: Value = serde_json::from_str(&raw).unwrap();
    assert!(serde_json::from_value::<AccessRequest>(stored["request"].clone()).is_ok());
    assert!(stored["request"].get("scopes").is_none());
    assert!(stored["request"].get("suggested_is").is_none());
    assert_eq!(stored["scopes"], body["scopes"]);
    assert_eq!(stored["suggested_is"], "project");
    assert_eq!(stored["request"]["pattern"], body["pattern"]);
    assert!(stored.get("granted_pattern").is_none());
    f.restart(None).await;
    assert_eq!(f.ok(&asker, "consent.request", body.clone()).await, filed);
    for (key, value) in [
        ("scopes", json!([body["scopes"][0], body["pattern"]])),
        ("suggested_is", json!("folder")),
        ("pattern", body["scopes"][0].clone()),
    ] {
        let mut changed = body.clone();
        changed[key] = value;
        let refusal = call(&f, &asker, "consent.request", changed).await;
        assert_refusal(&refusal, key);
    }
    let mut legacy = body.clone();
    let legacy_fields = legacy.as_object_mut().unwrap();
    legacy_fields.remove("scopes");
    legacy_fields.remove("suggested_is");
    let refusal = call(&f, &asker, "consent.request", legacy).await;
    assert_refusal(&refusal, "scopes");
    let card = f
        .ok(
            &routes()[0].1,
            "consent.get",
            json!({"elicitationId":id,"clientFeatures":features()}),
        )
        .await;
    assert_eq!(card["suggestedIs"], "project");
    assert_eq!(card["pattern"], body["pattern"]);
    assert_eq!(card["options"].as_array().unwrap().len(), 8);

    let old_app = &routes()[0].1;
    let accepted = f
        .ok(
            old_app,
            "consent.answer",
            json!({"elicitationId":id,"choiceId":"allow_scope"}),
        )
        .await;
    assert_eq!(accepted["ok"], true);
    let read = f
        .ok(&asker, "consent.get", json!({"elicitation_id":id}))
        .await;
    assert_eq!(read["outcome"], "allow_scope");
    assert_eq!(read["granted_pattern"], body["pattern"]);
}

/// The button may name the folder whole, so the card has no row for it. But an app that
/// shows no button labels in its history would then not say what was allowed.
#[tokio::test]
async fn the_history_names_what_a_lasting_answer_allowed() {
    let f = Fixture::open_with_home("/Users/alice").await;
    let desktop = &routes()[0].1;
    let one_file = "/Users/alice/Work/orchard/plan.md";
    let cases = [
        (
            "allow_scope",
            None,
            Some("~/Work/orchard and everything in it"),
        ),
        ("allow_scope_6", None, Some("~/Work and everything in it")),
        ("allow_once", None, None),
        ("deny", None, None),
        (
            "allow_scope",
            Some(one_file),
            Some("~/Work/orchard/plan.md"),
        ),
        ("allow_scope", Some("**"), Some("Everything")),
        ("allow_once", Some(one_file), None),
    ];
    for (i, (choice, only_pattern, covers)) in cases.into_iter().enumerate() {
        let mut body = filing(&format!("history-{i}"));
        if let Some(pattern) = only_pattern {
            body["paths"] = json!([one_file]);
            body["pattern"] = json!(pattern);
            body.as_object_mut().unwrap().remove("scopes");
            body.as_object_mut().unwrap().remove("suggested_is");
        }
        let id = f.ok(&asker(), "consent.request", body).await["elicitation_id"].clone();
        let answer = json!({"elicitationId":id,"choiceId":choice,"clientFeatures":features()});
        assert_eq!(f.ok(desktop, "consent.answer", answer).await["ok"], true);
        let history = f.ok(desktop, "consent.history", json!({})).await;
        let entries = history["entries"].as_array().unwrap();
        let entry = entries.iter().find(|entry| entry["id"] == id).unwrap();
        let shown: Vec<_> = entry["facts"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|fact| fact["label"] == "Covers")
            .map(|fact| fact["value"].as_str().unwrap())
            .collect();
        assert_eq!(shown, Vec::from_iter(covers), "{choice} {only_pattern:?}");
    }
}

/// Only the form of the card that lists all folders is too large here: without the
/// choice, the same request fits.
#[tokio::test]
async fn folders_that_make_the_card_too_large_refuse_the_filing() {
    let f = Fixture::open_with_home("/Users/alice").await;
    let mut body = filing("huge-folders");
    // A card names its paths twice, and each folder once.
    body["paths"] = json!(["a", "b"].map(|name| format!("/garden/{}", name.repeat(475_000))));
    body["pattern"] = json!("/garden/**");
    let mut without = body.clone();
    without["call_key"] = json!("huge-paths");
    without.as_object_mut().unwrap().remove("scopes");
    without.as_object_mut().unwrap().remove("suggested_is");
    f.ok(&asker(), "consent.request", without).await;

    let mut folder = format!("/garden/{}", "c".repeat(43_000));
    let mut scopes = vec!["/garden/**".to_owned(), format!("{folder}/**")];
    for part in ["d", "e", "f", "g", "h", "i"] {
        folder = format!("{folder}/{part}");
        scopes.push(format!("{folder}/**"));
    }
    scopes.reverse();
    body["scopes"] = json!(scopes);
    let refused = call(&f, &asker(), "consent.request", body).await;
    let error = &refused["reply"]["error"];
    assert_eq!(error["code"], "elicitation_request_too_large");
    let message = error["message"].as_str().unwrap();
    assert!(message.contains("the card would be larger"), "{message}");
}

/// Approvals was updated while a question was open, and the requester files it again
/// with the folders that it can offer now.
#[tokio::test]
async fn a_question_from_before_folders_goes_on_without_them() {
    let f = Fixture::open_with_home("/Users/alice").await;
    let asker = asker();
    let body = filing("before-folders");
    let mut before = body.clone();
    before.as_object_mut().unwrap().remove("scopes");
    before.as_object_mut().unwrap().remove("suggested_is");
    let filed = f.ok(&asker, "consent.request", before).await;
    assert_eq!(f.ok(&asker, "consent.request", body).await, filed);

    let id = &filed["elicitation_id"];
    let desktop = &routes()[0].1;
    let card = f
        .ok(
            desktop,
            "consent.get",
            json!({"elicitationId":id,"clientFeatures":features()}),
        )
        .await;
    assert_eq!(card["options"].as_array().unwrap().len(), 3);
    let answer = json!({"elicitationId":id,"choiceId":"allow_scope"});
    assert_eq!(f.ok(desktop, "consent.answer", answer).await["ok"], true);
    let read = f
        .ok(&asker, "consent.get", json!({"elicitation_id":id}))
        .await;
    assert_eq!(read["outcome"], "allow_scope");
    assert!(read.get("granted_pattern").is_none(), "{read}");
}

#[tokio::test]
async fn no_folder_is_saved_on_timeout_verification_failure_or_a_losing_answer() {
    let f = Fixture::open_with_home("/Users/alice").await;
    let asker = asker();
    let phone = &routes()[2].1;
    let mut body = filing("presence");
    body["require_presence"] = json!(true);
    let filed = f.ok(&asker, "consent.request", body).await;
    let id = &filed["elicitation_id"];
    let waited = f
        .ok(
            &asker,
            "consent.await",
            json!({"elicitation_id":id,"timeout_ms":0}),
        )
        .await;
    assert_eq!(waited["state"], "pending:user");
    assert!(waited.get("granted_pattern").is_none());
    let params = json!({"elicitationId":id,"choiceId":"allow_scope_1","clientFeatures":features()});
    let first = f.ok(phone, "consent.answer", params.clone()).await;
    assert_eq!(first["code"], "elicitation_presence_required");
    assert_eq!(first["elicitation"]["state"], "pending");
    let deny = f
        .ok(
            phone,
            "consent.answer",
            json!({"elicitationId":id,"choiceId":"deny"}),
        )
        .await;
    assert_eq!(deny["ok"], true);
    assert_eq!(deny["elicitation"]["options"].as_array().unwrap().len(), 1);
    let late = f.ok(&routes()[0].1, "consent.answer", params).await;
    assert_eq!(late["code"], "conflict");
    assert_eq!(late["elicitation"]["answeredChoiceId"], "deny");
    let read = f
        .ok(&asker, "consent.get", json!({"elicitation_id":id}))
        .await;
    assert_eq!(read["outcome"], "deny");
    assert!(read.get("granted_pattern").is_none());
}
