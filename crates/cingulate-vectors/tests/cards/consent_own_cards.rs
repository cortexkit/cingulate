use crate::consent_own_cards;
use crate::support;
use crate::whole_corpus;

use std::fs;

use serde_json::{json, Value};

#[tokio::test(flavor = "current_thread")]
async fn the_samples_are_what_the_handler_replies() {
    whole_corpus::check(
        &support::corpus(consent_own_cards::CORPUS),
        consent_own_cards::generate().await,
    );
}

/// What the README promises about each step.
#[test]
fn a_module_reaches_its_own_cards_only() {
    let reply = |file: &str, story: &str| -> Value {
        let path = support::corpus(consent_own_cards::CORPUS).join(file);
        let file: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let steps = file["steps"].as_array().unwrap();
        let step = steps.iter().find(|step| step["story"] == story).unwrap();
        step["reply"].clone()
    };
    let page = reply("late-yes.json", "the module reads it without a session");
    let records = page["result"]["records"].as_array().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["answered_choice_id"], "allow_always");
    let rest = reply("late-yes.json", "nothing is left");
    assert_eq!(rest["result"]["records"], json!([]));
    let card = reply("by-id.json", "the module looks up the card");
    assert_eq!(card["result"]["state"], "pending");
    let card = reply("by-id.json", "the module takes the card back");
    assert_eq!(card["result"]["state"], "withdrawn");
    for story in [
        "without all_scopes only cards filed on this route",
        "another module's answers",
    ] {
        assert_eq!(
            reply("limits.json", story)["result"]["records"],
            json!([]),
            "{story}"
        );
    }
    for (story, code) in [
        (
            "a session can't read for the others",
            "elicitation_requester_refused",
        ),
        ("only true is allowed", "elicitation_invalid_request"),
        ("another module's card", "elicitation_not_owner"),
        ("waiting needs the session's route", "elicitation_not_owner"),
    ] {
        assert_eq!(reply("limits.json", story)["code"], code, "{story}");
    }
}
