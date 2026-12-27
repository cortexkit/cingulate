use std::{collections::BTreeMap, fs, path::Path};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::HandlerOutcome;

use crate::{config_plan, config_plan_local, support, watch_pending};

pub const CORPUS: &str = "config-plan-authors-v1";

pub fn filing() -> Value {
    let mut params = config_plan_local::dedup_filing();
    params.as_object_mut().unwrap().remove("expires_in_ms");
    params["config_plan"]["affected_projects"] = json!(["garden"]);
    params["config_plan"]["changes"] = json!([
        {"module_id":"example-tools","path":"/show_labels","old":false,"new":true,
            "old_source":"default","new_source":"user","apply":"live"},
        {"module_id":"example-tools","path":"/wait","project_id":"garden","old":1800,"new":8100,
            "old_source":"default","new_source":"project","apply":"live"},
    ]);
    params["changed_by"] = json!([
        {"module_id":"example-tools","path":"/show_labels","authors":[
            {"agent_id":"agent_0123456789abcdef","by":"tool"}
        ]},
        {"module_id":"example-tools","path":"/wait","project_id":"garden","authors":[
            {"agent_id":"agent_fedcba9876543210","by":"command","worker":true,
                "description":"Raise the wait for the long build"}
        ],"others":true},
    ]);
    params
}

pub fn with_answer_words(mut params: Value) -> Value {
    params["answer_words"] = json!({
        "approve":"Use the new settings","decline":"Keep the approved ones",
        "note":"If you keep the approved ones, the file stays as it is and its new values have no effect."
    });
    params
}

pub fn project_file() -> Value {
    let mut params = with_answer_words(filing());
    params["config_plan"]["changes"] = json!([params["config_plan"]["changes"][1]]);
    params["changed_by"] = json!([params["changed_by"][1]]);
    params["decline_does"] = json!("leaves_the_file");
    params
}

pub fn user_file() -> Value {
    let mut params = filing();
    params["config_plan"]["changes"] = json!([params["config_plan"]["changes"][0]]);
    params["config_plan"]
        .as_object_mut()
        .unwrap()
        .remove("affected_projects");
    params["changed_by"] = json!([params["changed_by"][0]]);
    params["decline_does"] = json!("restores_the_file");
    params
}

pub fn without_authors(mut params: Value) -> Value {
    params.as_object_mut().unwrap().remove("changed_by");
    params
}

async fn file(f: &support::Fixture, params: Value) -> Value {
    let filed = f
        .ok(&config_plan::filer(), "consent.request", params.clone())
        .await;
    json!({"method":"consent.request","params":params,"reply":{"result":filed}})
}

pub async fn list(f: &support::Fixture) -> Value {
    let params = json!({"clientFeatures":["config-plan"]});
    let listed = f
        .ok(
            &config_plan::phone(),
            "consent.list_pending",
            params.clone(),
        )
        .await;
    json!({"method":"consent.list_pending","params":params,"reply":{"result":listed}})
}

pub async fn card(params: Value) -> Value {
    let f = support::Fixture::open(None).await;
    f.pin_store_instance(watch_pending::INSTANCE);
    let filing = file(&f, params).await;
    let id = filing["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap();
    let operator_reads = config_plan_local::pending_operator_reads(&f, id).await;
    json!({"filing":filing,"operator_reads":operator_reads})
}

pub async fn answered(choice: &str, params: Value) -> Value {
    let f = support::Fixture::open(None).await;
    let filing = file(&f, params).await;
    let id = filing["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap();
    let params = if choice == "approve" {
        config_plan_local::signed_answer(id, choice, false)
    } else {
        json!({"elicitationId":id,"choiceId":choice,"expectedRound":0,"clientFeatures":["config-plan"]})
    };
    let phone = config_plan::phone();
    let answered = f.ok(&phone, "consent.answer", params.clone()).await;
    assert_eq!(answered["ok"], true);
    let read = json!({"elicitation_id":id});
    let requester = f
        .ok(&config_plan::filer(), "consent.get", read.clone())
        .await;
    let history = f.ok(&phone, "consent.history", json!({})).await;
    json!({
        "filing":filing,
        "answer":{"method":"consent.answer","params":params,"reply":{"result":answered}},
        "requester_read":{"method":"consent.get","params":read,"reply":{"result":requester}},
        "history":{"method":"consent.history","params":{},"reply":{"result":history}},
    })
}

pub async fn unchanged() -> Value {
    let f = support::Fixture::open(None).await;
    f.pin_store_instance(watch_pending::INSTANCE);
    let first = file(&f, with_answer_words(filing())).await;
    let before = list(&f).await;
    let mut less = filing();
    less["changed_by"].as_array_mut().unwrap().pop();
    let repeat = file(&f, less).await;
    let after = list(&f).await;
    json!({"filings":[first,repeat],"before":before,"after":after})
}

pub async fn added_in_place() -> Value {
    let f = support::Fixture::open(None).await;
    f.pin_store_instance(watch_pending::INSTANCE);
    let params = json!({
        "cursor":{"instance":watch_pending::INSTANCE,"version":0},"clientFeatures":["config-plan"],
    });
    let phone = config_plan::phone();
    let mut watch = watch_pending::Watch::open(&f.handler, &phone, params.clone());
    let first = file(&f, without_authors(filing())).await;
    let before = watch.next_value().await;
    let repeat = file(&f, with_answer_words(filing())).await;
    let after = watch.next_value().await;
    watch.unsubscribe();
    assert!(matches!(watch.outcome().await, HandlerOutcome::Streamed));
    json!({"filings":[first,repeat],"watch":{
        "method":"consent.watch_pending","params":params,"items":[before,after],
    }})
}

async fn refusals() -> Value {
    let f = support::Fixture::open(None).await;
    let settings = config_plan::filer();
    let other = support::owner();
    let with = |pointer: &str, value: Value| {
        let mut params = with_answer_words(filing());
        *params.pointer_mut(pointer).unwrap() = value;
        params
    };
    let mut wrong_kind_authors = support::app_body();
    wrong_kind_authors["changed_by"] = filing()["changed_by"].clone();
    let wrong_kind_words = with_answer_words(support::app_body());
    let cases = [
        (
            "no_matching_change",
            &settings,
            with("/changed_by/0/path", json!("/not_changed")),
        ),
        (
            "same_change_twice",
            &settings,
            with("/changed_by/1", filing()["changed_by"][0].clone()),
        ),
        (
            "five_authors",
            &settings,
            with(
                "/changed_by/0/authors",
                json!(vec![json!({"by":"tool"}); 5]),
            ),
        ),
        (
            "no_authors_or_others",
            &settings,
            with(
                "/changed_by/0",
                json!({"module_id":"example-tools","path":"/show_labels"}),
            ),
        ),
        (
            "label_too_long",
            &settings,
            with("/answer_words/approve", json!("a".repeat(41))),
        ),
        (
            "note_on_two_lines",
            &settings,
            with(
                "/answer_words/note",
                json!("Keep the old settings.\nThe file stays as it is."),
            ),
        ),
        ("authors_on_consent", &other, wrong_kind_authors),
        ("answer_words_on_consent", &other, wrong_kind_words),
    ];
    let mut records = Vec::new();
    for (case, stamp, params) in cases {
        let error = f
            .call(stamp, "consent.request", params.clone())
            .await
            .expect_err(case);
        assert_eq!(error["code"], "elicitation_invalid_request");
        records.push(
            json!({"case":case,"method":"consent.request","params":params,"reply":{"error":error}}),
        );
    }
    assert_eq!(list(&f).await["reply"]["result"]["records"], json!([]));
    json!(records)
}

pub async fn generate(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut sparse = filing();
    sparse["config_plan"]["changes"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "module_id":"example-tools","path":"/show_status","old":true,"new":false,
            "old_source":"default","new_source":"user","apply":"live",
        }));
    let mut files = BTreeMap::new();
    for (name, sample) in [
        ("two-changes.json", card(filing()).await),
        ("a-change-without-authors.json", card(sparse).await),
        (
            "approve.json",
            answered("approve", with_answer_words(filing())).await,
        ),
        (
            "decline.json",
            answered("decline", with_answer_words(filing())).await,
        ),
        ("unchanged.json", unchanged().await),
        ("added-in-place.json", added_in_place().await),
        ("project-decline-does.json", card(project_file()).await),
        (
            "user-decline-does.json",
            answered("decline", user_file()).await,
        ),
        ("refusals.json", refusals().await),
    ] {
        files.insert(name.to_owned(), config_plan_local::pretty(sample));
    }
    files.insert(
        "README.md".into(),
        fs::read(root.join("README.md")).unwrap(),
    );
    let sums = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect::<String>();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    files
}
