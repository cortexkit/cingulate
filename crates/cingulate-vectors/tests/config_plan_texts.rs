#[path = "support/config_plan.rs"]
mod config_plan;
#[path = "support/config_plan_desktop.rs"]
mod config_plan_desktop;
#[path = "support/config_plan_local.rs"]
#[allow(dead_code)]
mod config_plan_local;
#[path = "support/config_plan_texts.rs"]
mod config_plan_texts;
#[path = "support/phone.rs"]
#[allow(dead_code)]
mod phone;
mod support;
#[path = "support/watch_pending.rs"]
#[allow(dead_code)]
mod watch_pending;

use config_plan_texts::{changed_in_place, directions_only_filing, filing, project_filing};
use serde_json::{json, Value};

#[tokio::test]
async fn config_plan_texts_served_vectors_and_checksums() {
    let root = support::corpus(config_plan_texts::CORPUS);
    for (name, bytes) in config_plan_texts::generate(&root).await {
        assert_eq!(std::fs::read(root.join(&name)).unwrap(), bytes, "{name}");
    }
}

/// The card members and the filing members that they come from.
const LISTS: [(&str, &str); 2] = [
    ("fieldTexts", "field_texts"),
    ("fieldDirections", "field_directions"),
];

/// An app refuses to sign a plan with a member that it doesn't know. The plan on
/// the card must therefore be the filed one, whatever stands beside it.
#[tokio::test]
async fn every_app_reads_the_texts_beside_an_unchanged_plan() {
    for params in [filing(), project_filing(), directions_only_filing()] {
        let sample = config_plan_texts::card(params.clone()).await;
        let reads = sample["operator_reads"].as_array().unwrap();
        assert_eq!(reads.len(), 9, "three reads on each of three routes");
        for read in reads {
            assert_eq!(read["params"]["clientFeatures"], json!(["config-plan"]));
            let card = match read["method"].as_str().unwrap() {
                "consent.list_pending" => &read["reply"]["result"]["records"][0],
                "consent.get" => &read["reply"]["result"],
                _ => &read["item"]["card"],
            };
            assert_eq!(card["configPlan"], params["config_plan"]);
            for (served, filed) in LISTS {
                assert_eq!(card.get(served), params.get(filed), "{served} in {read}");
                assert_eq!(card.get(filed), None);
            }
        }
    }
}

#[tokio::test]
async fn other_words_for_the_same_plan_change_the_open_card() {
    let sample = changed_in_place().await;
    let id = |index: usize| &sample["filings"][index]["reply"]["result"]["elicitation_id"];
    assert_eq!(id(0), id(1));
    let items = sample["open_page"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    for (index, item) in items.iter().enumerate() {
        assert_eq!(item["type"], "changed");
        assert_eq!(&item["card"]["elicitationId"], id(0));
        assert_eq!(item["card"]["state"], "pending");
        assert_eq!(item["card"].get("replaces"), None);
        for (served, filed) in LISTS {
            assert_eq!(
                item["card"][served],
                sample["filings"][index]["params"][filed]
            );
        }
    }
    let listed = &sample["list_now"]["reply"]["result"]["records"];
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert_eq!(listed[0]["fieldTexts"][1]["title"], "How long to wait");
}

/// What the person signed is the plan. The answer and what the requester verifies
/// are the same with and without the words.
#[tokio::test]
async fn the_texts_are_no_part_of_the_answer() {
    let mut plain = filing();
    for (_, list) in LISTS {
        plain.as_object_mut().unwrap().remove(list);
    }
    let mut records = Vec::new();
    for params in [filing(), plain] {
        let f = support::Fixture::open(None).await;
        let id = f.request(&config_plan::filer(), params).await;
        let answer = config_plan_local::signed_answer(&id, "approve", false);
        let answered = f
            .ok(&config_plan::phone(), "consent.answer", answer.clone())
            .await;
        assert_eq!(answered["ok"], true);
        let read = json!({"elicitation_id":id});
        let mut record = f.ok(&config_plan::filer(), "consent.get", read).await;
        assert_eq!(record["statement"], answer["statement"]);
        for (_, list) in LISTS {
            record.as_object_mut().unwrap().remove(list);
        }
        records.push(record);
    }
    assert_eq!(records[0], records[1]);
}

/// A refusal can end in a log, and what a row says can come from anywhere.
#[tokio::test]
async fn a_refusal_names_the_row_and_quotes_none_of_it() {
    let cases = config_plan_texts::refusals().await;
    let cases = cases.as_array().unwrap();
    assert_eq!(cases.len(), 12);
    for case in cases {
        let refusal = &case["reply"]["error"];
        assert_eq!(refusal["code"], "elicitation_invalid_request", "{case}");
        let message = refusal["message"].as_str().unwrap();
        let whole_filing = [
            "a_null_list",
            "a_list_inside_the_plan",
            "another_kind_of_card",
        ];
        if !whole_filing.contains(&case["case"].as_str().unwrap()) {
            assert!(
                message.contains(['0', '1', '2']) && message.contains("]"),
                "{message}"
            );
        }
        for quoted in [
            "Example Tools",
            "Waiting",
            "/wait",
            "example-tools",
            "2 h",
            "aaaa",
            "looser",
            "garden",
            "description",
        ] {
            assert!(!message.contains(quoted), "{message}");
        }
    }
    let first: &Value = &cases[0]["reply"]["error"]["message"];
    assert_eq!(
        first,
        "field_texts[0] must have the module_id, path and project_id of config_plan.changes[0]"
    );
}
