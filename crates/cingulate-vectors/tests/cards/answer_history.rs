use crate::answer_history;
use crate::support;

use std::{collections::BTreeSet, fs};

use serde_json::{json, Value};

#[tokio::test(flavor = "current_thread")]
async fn the_samples_are_what_the_handler_replies() {
    let root = support::corpus(answer_history::CORPUS);
    let files = answer_history::generate().await;
    let recorded: BTreeSet<String> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(recorded, files.keys().cloned().collect());
    for (name, bytes) in files {
        assert!(
            fs::read(root.join(&name)).unwrap() == bytes,
            "{name} differs from the live handler"
        );
    }
}

fn steps(file: &str) -> Vec<Value> {
    let bytes = fs::read(support::corpus(answer_history::CORPUS).join(file)).unwrap();
    let file: Value = serde_json::from_slice(&bytes).unwrap();
    file["steps"].as_array().unwrap().clone()
}

fn page<'a>(steps: &'a [Value], story: &str) -> &'a Value {
    let mut found = steps.iter().filter(|step| step["story"] == story);
    let step = found.next().unwrap_or_else(|| panic!("no story {story}"));
    assert!(found.next().is_none(), "{story} is there twice");
    &step["reply"]["result"]
}

fn list<'a>(page: &'a Value, member: &str) -> Vec<&'a Value> {
    let entries = page["entries"].as_array().unwrap().iter();
    entries.map(|entry| &entry[member]).collect()
}

/// What the README promises about the pages.
#[test]
fn the_pages_show_each_case() {
    let steps = steps("pages.json");
    let pages: Vec<_> = ["first page", "next page", "last page"]
        .into_iter()
        .map(|story| page(&steps, story))
        .collect();
    let lengths: Vec<_> = pages.iter().map(|page| list(page, "id").len()).collect();
    assert_eq!(lengths, [4, 4, 1]);
    assert!(pages[0]["next_before"].is_string() && pages[1]["next_before"].is_string());
    assert!(pages[2].get("next_before").is_none());
    let times: Vec<_> = pages
        .iter()
        .flat_map(|page| list(page, "answeredAtMs"))
        .map(|at| at.as_i64().unwrap())
        .collect();
    assert!(times.windows(2).all(|pair| pair[0] > pair[1]));

    let all: Vec<&Value> = pages
        .iter()
        .flat_map(|page| page["entries"].as_array().unwrap())
        .collect();
    let entry = |start: &str| {
        *all.iter()
            .find(|entry| entry["summary"].as_str().unwrap().starts_with(start))
            .unwrap_or_else(|| panic!("no entry {start}"))
    };
    let standing: BTreeSet<_> = all
        .iter()
        .filter(|entry| entry["choice"]["standing"] == true)
        .map(|entry| entry["choice"]["answer"].as_str().unwrap())
        .collect();
    assert_eq!(
        standing.into_iter().collect::<Vec<_>>(),
        ["Allowed in part", "Always allowed"]
    );
    let device = support::answer_routes::DEVICE;
    assert_eq!(
        entry("Open your seed orders?")["answeredBy"],
        json!({"kind":"person","device":device,"deviceName":"Zoe's phone","deviceKind":"phone","verified":true})
    );
    assert_eq!(
        entry("Change /Users/zoe/garden/plan.md")["answeredBy"],
        json!({"kind":"person","surface":"operator_app"})
    );
    let words: BTreeSet<_> = all
        .iter()
        .map(|entry| entry["choice"]["answer"].as_str().unwrap())
        .collect();
    assert_eq!(
        words.into_iter().collect::<Vec<_>>(),
        [
            "Allowed in part",
            "Allowed once",
            "Always allowed",
            "Not allowed"
        ]
    );

    let part = entry("Use 2 saved secrets");
    assert_eq!(part["refused"].as_array().unwrap().len(), 1);
    assert_eq!(part["refused"][0]["label"], "seed-shop-key");

    let email = entry("Send email with Gmail");
    assert_eq!(email["choice"]["answer"], "Allowed once");
    let bytes = fs::read(support::corpus(answer_history::CORPUS).join("pages.json")).unwrap();
    let text = String::from_utf8(bytes).unwrap();
    // The preview of the email, and the note that is only for the worker.
    for never in [
        "@example",
        "First line",
        "Status",
        "Only in the garden folder",
    ] {
        assert!(!text.contains(never), "{never}");
    }

    let grant = entry("Secret weather-key");
    assert!(grant["summary"].as_str().unwrap().contains("For Cedar"));
    let computers = grant["details"].as_array().unwrap().last().unwrap();
    assert_eq!(
        computers,
        &json!({"label":"Computers","value":"Studio, Laptop"})
    );

    // The vault asked, for Cedar.
    assert_eq!(grant["about"], json!(["agent-cedar"]));
    assert!(grant["subject"].get("agentId").is_none());

    let nameless = entry("Open the garden forum?");
    assert_eq!(nameless["subject"]["agentId"], "agent-birch");
    assert_eq!(nameless["subject"]["label"], "Birch");
    for page in &pages {
        assert!(page["names"].get("agent-birch").is_none());
    }
    assert_eq!(entry("Run: rm")["subject"]["quickSession"], true);
    assert_eq!(
        entry("Run a command outside")["subject"]["workerTitle"],
        "Water the beds"
    );
    assert_eq!(
        entry("Change the planting board")["subject"]["federated"]["peer_name"],
        "Laptop"
    );

    let fonso = page(&steps, "answered by a Fonso");
    assert_eq!(
        list(fonso, "answeredBy"),
        vec![&json!({"kind":"fonso","agentId":"agent-cedar"}); 2]
    );
    assert_eq!(fonso["names"], json!({"agent-cedar":"Cedar"}));
    let marble = page(&steps, "one agent");
    assert_eq!(list(marble, "id").len(), 1);
    assert_eq!(marble["names"], json!({"agent-marble":"Marble"}));
}

#[test]
fn the_rarer_members_are_each_shown_once() {
    let steps = steps("members.json");
    let page = page(&steps, "rarer members");
    let entries = page["entries"].as_array().unwrap();
    let [both, mail, planner, plan, weather] = &entries[..] else {
        panic!("{} entries", entries.len())
    };
    assert_eq!(both["about"], json!(["agent-cedar", "agent-marble"]));
    assert_eq!(
        page["names"],
        json!({"agent-cedar":"Cedar","agent-marble":"Marble"})
    );
    assert_eq!(mail["target"]["id"], "@example/plugin-mail");
    assert_eq!(planner["picked"], json!(["Garden beds", "Garden Club"]));
    assert_eq!(plan["shortened"], true);
    assert!(plan["facts"][0]["value"].as_str().unwrap().ends_with('…'));
    let by = &weather["answeredBy"];
    assert_eq!(by["deviceName"], "Zoe's old phone");
    assert_eq!(by["deviceRemoved"], true);
    for (member, count) in [("picked", 1), ("shortened", 1), ("about", 1)] {
        let with = entries.iter().filter(|entry| entry.get(member).is_some());
        assert_eq!(with.count(), count, "{member}");
    }

    let marble = self::page(&steps, "found by a Fonso it was for");
    assert_eq!(marble["entries"], json!([both]));
}

#[test]
fn a_command_is_marked_in_the_samples() {
    let bytes = fs::read(support::corpus(answer_history::CORPUS).join("pages.json")).unwrap();
    let file: Value = serde_json::from_slice(&bytes).unwrap();
    let entries = file["steps"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|step| step["reply"]["result"]["entries"].as_array().unwrap());
    let pairs = entries.flat_map(|entry| {
        ["facts", "details"]
            .into_iter()
            .flat_map(|list| entry[list].as_array().cloned().unwrap_or_default())
    });
    let code: BTreeSet<_> = pairs
        .filter(|pair| pair["code"] == true)
        .map(|pair| pair["value"].as_str().unwrap().to_owned())
        .collect();
    let expected = ["rm -r old-plans", "water-beds --bed 4"];
    assert!(code.iter().eq(expected), "{code:?}");
}

#[test]
fn the_other_files_show_an_empty_history_and_the_refusals() {
    let empty = steps("empty.json");
    let empty = page(&empty, "nothing answered yet");
    assert_eq!(
        (&empty["entries"], &empty["names"]),
        (&json!([]), &json!({}))
    );
    assert!(empty.get("next_before").is_none());
    for step in steps("refusals.json") {
        let code = match step["story"].as_str().unwrap() {
            "a wrong parameter" => "elicitation_invalid_request",
            _ => "elicitation_operator_required",
        };
        assert_eq!(step["reply"]["code"], code, "{step}");
    }
}

#[test]
fn removed_permissions_stand_in_the_history() {
    let steps = steps("removed.json");
    let declined = &page(&steps, "a declined question")["results"][0];
    assert_eq!(declined["code"], "operator_confirmation_declined");
    let page = page(&steps, "the removals");
    assert_eq!(
        list(page, "summary"),
        [
            "Removed a \"Don't allow\" · Garden mail · Sending email to example.test",
            "Revoked · use weather-key on api.weather.example/v1",
            "Revoked · Garden mail · Send email from this account",
        ]
    );
    assert_eq!(list(page, "kind"), ["permission_removed"; 3]);
    let choices = list(page, "choice");
    assert_eq!(choices[1]["id"], "all_computers");
    let answers: Vec<_> = choices.iter().map(|choice| &choice["answer"]).collect();
    assert_eq!(answers, ["Removed", "Revoked", "Revoked"]);
    assert_eq!(list(page, "was"), ["deny", "allow", "allow"]);
    let verified: Vec<_> = list(page, "answeredBy")
        .iter()
        .map(|by| by["verified"] == true)
        .collect();
    assert_eq!(verified, [true, false, false]);
}

#[test]
fn one_entry_stays_after_deleting() {
    let steps = steps("deleted.json");
    let story = |name: &str| steps.iter().find(|step| step["story"] == name).unwrap();
    let declined = &story("a declined check")["reply"];
    assert_eq!(declined["code"], "elicitation_presence_required");
    assert_eq!(story("deleted")["reply"], json!({"result":{"deleted":11}}));
    let page = page(&steps, "the list after deleting");
    assert_eq!(list(page, "kind"), ["history_deleted"]);
    assert_eq!(list(page, "summary"), ["History deleted"]);
}
