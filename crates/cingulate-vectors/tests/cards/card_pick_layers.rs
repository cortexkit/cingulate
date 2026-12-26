use std::fs;

use serde_json::{json, Value};

use crate::{card_pick_layers as layers, support, whole_corpus};

#[tokio::test(flavor = "current_thread")]
async fn the_samples_are_what_the_handler_replies() {
    whole_corpus::check(&support::corpus(layers::CORPUS), layers::generate().await);
}

/// What the README promises about the replies.
#[test]
fn an_app_gets_both_layers_and_the_requester_gets_exactly_the_ticked_ids() {
    let read = |file: &str| -> Value {
        let path = support::corpus(layers::CORPUS).join(file);
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    };
    let history = read("phone-history-reply.json");
    // Newest first.
    let history = history["result"]["entries"].as_array().unwrap();
    assert_eq!(history.len(), layers::ANSWERS.len());
    for ((card, picked, labels), entry) in layers::ANSWERS.iter().zip(history.iter().rev()) {
        let filed = read(&format!("{card}-filing-request.json"));
        let mut options = filed["params"]["card_picks"]["sections"][0]["options"].clone();
        for option in options.as_array_mut().unwrap() {
            if let Some(out) = option.as_object_mut().unwrap().remove("stays_out") {
                option["staysOut"] = out;
            }
        }
        for app in ["phone", "desktop"] {
            let shown = read(&format!("{card}-{app}-get-reply.json"));
            let section = &shown["result"]["cardPicks"]["sections"][0];
            assert_eq!(section["options"], options, "{card}: {app}");
        }
        let settled = &read(&format!("{card}-requester-get-reply.json"))["result"];
        assert_eq!(settled["state"], "answered", "{card}");
        assert_eq!(settled["selections"], json!({"mail": picked}), "{card}");
        assert_eq!(entry["picked"], json!(labels), "{card}");
    }
    for (name, member) in [
        ("in-nobody", "in"),
        ("in-a-mailbox", "in"),
        ("not-directly-after", "in"),
        ("stays-out-false", "stays_out"),
        ("stays-out-of-nothing", "stays_out"),
        ("more-of-a-mailbox", "more"),
    ] {
        let reply = read(&format!("refused-{name}-reply.json"));
        let text = reply.to_string();
        assert!(text.contains("elicitation_invalid_request"), "{text}");
        let field = format!("card_picks.sections.options.{member} is invalid");
        assert!(text.contains(&field), "{text}");
    }
}
