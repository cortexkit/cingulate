use std::fs;

use serde_json::Value;

use crate::{consent_requester_callosum, support, whole_corpus};

#[tokio::test(flavor = "current_thread")]
async fn the_samples_are_what_the_handler_replies() {
    whole_corpus::check(
        &support::corpus(consent_requester_callosum::CORPUS),
        consent_requester_callosum::generate().await,
    );
}

/// What the README promises about the replies.
#[test]
fn only_a_checked_yes_counts() {
    let replies = |file: &str| -> Vec<Value> {
        let path = support::corpus(consent_requester_callosum::CORPUS).join(file);
        let file: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let steps = file["steps"].as_array().unwrap();
        steps.iter().map(|step| step["reply"].clone()).collect()
    };
    let yes = replies("yes.json");
    assert_eq!(yes[0], yes[1], "one card for the same filing");
    for card in [&yes[2]["result"], &yes[3]["result"]] {
        assert_eq!(card["requesterName"], "Connected Devices");
        assert!(card.get("expiresAtMs").is_none() && card.get("binding").is_none());
    }
    assert_eq!(yes[4]["result"]["code"], "elicitation_presence_required");
    let read = &yes[6]["result"];
    assert_eq!(read["answered_choice_id"], "use");
    assert_eq!(read["presence"], "verified");
    assert!(read["answered_device"].is_string() && read["binding"].is_object());

    let no = &replies("no.json")[2]["result"];
    assert_eq!(no["answered_choice_id"], "wait");
    assert!(no.get("presence").is_none());

    let withdrawn = replies("withdrawn.json");
    assert_eq!(withdrawn[2]["result"]["state"], "withdrawn");
    assert_eq!(withdrawn[3]["result"]["state"], "withdrawn");

    let refused = replies("refused.json");
    assert_eq!(refused[0]["code"], "elicitation_invalid_request");
    assert_eq!(refused[1]["code"], "elicitation_requester_refused");
}
