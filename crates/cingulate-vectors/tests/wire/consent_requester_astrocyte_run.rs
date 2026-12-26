use std::fs;

use serde_json::Value;

use crate::{consent_requester_astrocyte_run as run, support, whole_corpus};

#[tokio::test(flavor = "current_thread")]
async fn the_samples_are_what_the_handler_replies() {
    whole_corpus::check(&support::corpus(run::CORPUS), run::generate().await);
}

/// What the README promises about the replies.
#[test]
fn a_phone_shows_the_card_as_filed_and_the_tracker_reads_the_exact_choice() {
    let read = |file: &str| -> Value {
        let path = support::corpus(run::CORPUS).join(file);
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    };
    let history = read("phone-history-reply.json");
    let history = history["result"]["entries"].as_array().unwrap();
    for (card, choice, in_history) in run::CARDS {
        let filed = &read(&format!("filing-{card}.json"))["params"];
        let shown = &read(&format!("{card}-phone-get-reply.json"))["result"];
        for member in ["title", "prompt", "facts", "options", "scope", "target"] {
            assert_eq!(shown[member], filed[member], "{card}: {member}");
        }
        assert_eq!(shown["requirePresence"], true);
        // An app may ignore what `scope` says, so the amount stands in the words.
        let facts = filed["facts"].as_array().unwrap();
        let extra = facts.last().unwrap()["value"].as_str().unwrap();
        for text in [&filed["title"], &filed["prompt"]] {
            assert!(text.as_str().unwrap().contains(extra), "{card}: {text}");
        }
        if choice != "deny" {
            let refused = read(&format!("{card}-phone-answer-without-check-reply.json"));
            assert_eq!(refused["result"]["code"], "elicitation_presence_required");
        }
        let settled = &read(&format!("{card}-requester-get-reply.json"))["result"];
        assert_eq!(settled["answered_choice_id"], choice);
        let entry = history
            .iter()
            .find(|entry| entry["title"] == filed["title"]);
        assert_eq!(entry.unwrap()["choice"]["answer"], in_history);
    }
}
