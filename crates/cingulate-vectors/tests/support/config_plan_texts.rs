use std::{collections::BTreeMap, fs, path::Path};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::HandlerOutcome;

use crate::{config_plan, config_plan_local, support, watch_pending};

pub const CORPUS: &str = "config-plan-texts-v1";

/// Two settings for the whole computer, with a text and a direction for each.
pub fn filing() -> Value {
    let mut params = config_plan_local::dedup_filing();
    params.as_object_mut().unwrap().remove("expires_in_ms");
    let change = |path: &str, old: Value, new: Value| {
        json!({"module_id":"example-tools","path":path,"old":old,"new":new,
            "old_source":"default","new_source":"user","apply":"live"})
    };
    params["config_plan"]["changes"] = json!([
        change("/ask_before_sending", json!(true), json!(false)),
        change("/wait", json!(1_800_000), json!(8_100_000)),
    ]);
    let text = |path: &str, title: &str, from: &str, to: &str| {
        json!({"module_id":"example-tools","module_name":"Example Tools","path":path,
            "title":title,"from":from,"to":to})
    };
    params["field_texts"] = json!([
        text("/ask_before_sending", "Ask before sending", "On", "Off"),
        text("/wait", "Waiting time", "30 min", "2 h 15 min"),
    ]);
    params["field_directions"] = json!([
        {"module_id":"example-tools","path":"/ask_before_sending","direction":"loosens"},
        {"module_id":"example-tools","path":"/wait","direction":"unknown"},
    ]);
    params
}

/// The same with the second setting changed for one project only.
pub fn project_filing() -> Value {
    let mut params = filing();
    params["config_plan"]["changes"][1]["new_source"] = json!("project");
    params["config_plan"]["affected_projects"] = json!(["garden"]);
    for rows in ["/config_plan/changes", "/field_texts", "/field_directions"] {
        params.pointer_mut(rows).unwrap()[1]["project_id"] = json!("garden");
    }
    params
}

pub fn directions_only_filing() -> Value {
    let mut params = filing();
    params.as_object_mut().unwrap().remove("field_texts");
    params
}

/// Record one filing and what the phone, a paired Desktop and the local Desktop
/// read: in the list, by itself and in the stream. None of them declares more than
/// `config-plan`.
pub async fn card(filing: Value) -> Value {
    let f = support::Fixture::open(None).await;
    f.pin_store_instance(watch_pending::INSTANCE);
    let filed = f
        .ok(&config_plan::filer(), "consent.request", filing.clone())
        .await;
    let id = filed["elicitation_id"].as_str().unwrap();
    let operator_reads = config_plan_local::pending_operator_reads(&f, id).await;
    json!({
        "filing":{"method":"consent.request","params":filing,"reply":{"result":filed}},
        "operator_reads":operator_reads,
    })
}

/// Record the same plan filed again with other words while a phone shows the card,
/// and the approval of it.
pub async fn changed_in_place() -> Value {
    let f = support::Fixture::open(None).await;
    f.pin_store_instance(watch_pending::INSTANCE);
    let (filer, phone) = (config_plan::filer(), config_plan::phone());
    let mut other_words = filing();
    other_words["field_texts"][1]["title"] = json!("How long to wait");
    other_words["field_texts"][1]["to"] = json!("2 hours 15 minutes");
    other_words["field_directions"][1]["direction"] = json!("tightens");

    let subscription = json!({
        "cursor":{"instance":watch_pending::INSTANCE,"version":0},
        "clientFeatures":["config-plan"],
    });
    let mut watch = watch_pending::Watch::open(&f.handler, &phone, subscription.clone());
    let mut filings = Vec::new();
    let mut items = Vec::new();
    for params in [filing(), other_words] {
        let filed = f.ok(&filer, "consent.request", params.clone()).await;
        items.push(watch.next_value().await);
        filings.push(json!({
            "method":"consent.request","params":params,"reply":{"result":filed},
        }));
    }
    watch.unsubscribe();
    assert!(matches!(watch.outcome().await, HandlerOutcome::Streamed));

    let list = json!({"clientFeatures":["config-plan"]});
    let listed = f.ok(&phone, "consent.list_pending", list.clone()).await;
    let id = filings[0]["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap();
    let answer = config_plan_local::signed_answer(id, "approve", false);
    let answered = f.ok(&phone, "consent.answer", answer.clone()).await;
    let read = json!({"elicitation_id":id});
    let record = f.ok(&filer, "consent.get", read.clone()).await;
    json!({
        "filings":filings,
        "open_page":{
            "method":"consent.watch_pending","params":subscription,"items":items,
        },
        "list_now":{"method":"consent.list_pending","params":list,"reply":{"result":listed}},
        "answer":{"method":"consent.answer","params":answer,"reply":{"result":answered}},
        "requester_read":{"method":"consent.get","params":read,"reply":{"result":record}},
    })
}

/// Record a filing for each rule that a list can break. None of them makes a card.
pub async fn refusals() -> Value {
    let f = support::Fixture::open(None).await;
    let with = |pointer: &str, value: Value| {
        let mut params = filing();
        *params.pointer_mut(pointer).unwrap() = value;
        params
    };
    let mut swapped = filing();
    swapped["field_texts"].as_array_mut().unwrap().swap(0, 1);
    let mut missing = filing();
    missing["field_directions"].as_array_mut().unwrap().pop();
    let mut extra = filing();
    let row = extra["field_texts"][1].clone();
    extra["field_texts"].as_array_mut().unwrap().push(row);
    let mut no_project = project_filing();
    no_project["field_texts"][1]
        .as_object_mut()
        .unwrap()
        .remove("project_id");
    let mut unknown_member = filing();
    unknown_member["field_texts"][1]["description"] = json!("How long a call may take.");
    let mut inside_the_plan = filing();
    let rows = inside_the_plan
        .as_object_mut()
        .unwrap()
        .remove("field_texts")
        .unwrap();
    inside_the_plan["config_plan"]["field_texts"] = rows;
    let mut other_kind = support::app_body();
    other_kind["field_texts"] = filing()["field_texts"].clone();

    let settings = config_plan::filer();
    let other = support::owner();
    let mut cases = Vec::new();
    for (case, stamp, params) in [
        ("rows_in_another_order", &settings, swapped),
        ("a_row_missing", &settings, missing),
        ("a_row_too_many", &settings, extra),
        ("a_row_without_its_project", &settings, no_project),
        ("an_unknown_member", &settings, unknown_member),
        ("a_null_list", &settings, with("/field_texts", Value::Null)),
        (
            "a_blank_title",
            &settings,
            with("/field_texts/0/title", json!(" ")),
        ),
        (
            "a_text_of_two_lines",
            &settings,
            with("/field_texts/1/to", json!("2 h\n15 min")),
        ),
        (
            "a_text_that_is_too_long",
            &settings,
            with("/field_texts/1/from", json!("a".repeat(121))),
        ),
        (
            "a_direction_of_two_words",
            &settings,
            with("/field_directions/0/direction", json!("much looser")),
        ),
        ("a_list_inside_the_plan", &settings, inside_the_plan),
        ("another_kind_of_card", &other, other_kind),
    ] {
        let refusal = f
            .call(stamp, "consent.request", params.clone())
            .await
            .expect_err(case);
        cases.push(json!({
            "case":case,"method":"consent.request","params":params,"reply":{"error":refusal},
        }));
    }
    let list = json!({"clientFeatures":["config-plan"]});
    let listed = f
        .ok(&config_plan::phone(), "consent.list_pending", list)
        .await;
    assert_eq!(listed["records"], json!([]));
    Value::Array(cases)
}

pub async fn generate(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    for (name, sample) in [
        ("both-lists.json", card(filing()).await),
        ("project-setting.json", card(project_filing()).await),
        ("directions-only.json", card(directions_only_filing()).await),
        ("changed-in-place.json", changed_in_place().await),
        ("refusals.json", refusals().await),
    ] {
        files.insert(name.to_owned(), config_plan_local::pretty(sample));
    }
    files.insert(
        "README.md".to_owned(),
        fs::read(root.join("README.md")).unwrap(),
    );
    let sums = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect::<String>();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    files
}
