#[path = "support/gmail_send_card.rs"]
mod gmail_send_card;
#[path = "support/mail_send_card.rs"]
mod mail_send_card;

#[allow(dead_code)]
#[path = "support/phone.rs"]
mod phone;
mod support;
#[allow(dead_code)]
#[path = "support/transient_preview.rs"]
mod transient_preview;
#[allow(dead_code)]
#[path = "support/watch_pending.rs"]
mod watch_pending;

use std::fs;

use serde_json::{json, Value};

const LOCAL_CARDS: [&str; 7] = [
    "phone-list.json",
    "phone-get.json",
    "phone-get-preview-only.json",
    "paired-desktop-get.json",
    "local-desktop-get.json",
    "phone-answer.json",
    "requester-get.json",
];
const LOCAL_PENDING: [&str; 5] = [
    "phone-list.json",
    "phone-get.json",
    "phone-get-preview-only.json",
    "paired-desktop-get.json",
    "local-desktop-get.json",
];
const SINGLE_RECIPIENT_CARDS: [&str; 3] = [
    "single-recipient-phone-get.json",
    "single-recipient-paired-desktop-get.json",
    "single-recipient-local-desktop-get.json",
];
const FEDERATED_CARDS: [&str; 3] = [
    "federated-phone-get.json",
    "federated-paired-desktop-get.json",
    "federated-local-desktop-get.json",
];

fn json_file(name: &str) -> Value {
    serde_json::from_slice(&fs::read(support::corpus(gmail_send_card::CORPUS).join(name)).unwrap())
        .unwrap()
}

fn card(sample: &Value) -> Value {
    let result = &sample["reply"]["result"];
    match sample["method"].as_str().unwrap() {
        "consent.list_pending" => result["records"][0].clone(),
        "consent.answer" => result["elicitation"].clone(),
        _ => result.clone(),
    }
}

#[tokio::test]
async fn gmail_send_card_samples_match_the_live_handler() {
    let root = support::corpus(gmail_send_card::CORPUS);
    for (name, bytes) in gmail_send_card::generate().await {
        let recorded = fs::read(root.join(&name)).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(recorded, bytes, "{name} differs from the live handler");
    }
}

#[test]
fn filings_match_the_recorded_requests() {
    let recording: Value =
        serde_json::from_slice(include_bytes!("inputs/email-send-v1.3/calls.json")).unwrap();
    for (file, carrier) in [
        ("filing.json", "local"),
        ("single-recipient-filing.json", "local_single_recipient"),
        ("federated-filing.json", "paired"),
    ] {
        assert_eq!(
            json_file(file),
            recording["consent_request"][carrier],
            "{file} must use the recorded consent request unchanged"
        );
    }
}

#[test]
fn served_scope_matches_the_filing_on_every_route() {
    let filing = json_file("filing.json");
    let filed_scope = filing["params"]["scope"].clone();
    assert_eq!(
        filed_scope,
        json!({
            "computer": "0123456789abcdef0123456789abcdef",
            "connection_id": "gmail-work",
            "operation": "gmail.send"
        })
    );
    for name in LOCAL_CARDS.into_iter().chain(SINGLE_RECIPIENT_CARDS) {
        let card = card(&json_file(name));
        assert_eq!(
            card.get("scope"),
            Some(&filed_scope),
            "{name} must preserve scope and its key spelling"
        );
    }

    assert!(json_file("federated-filing.json")["params"]
        .get("scope")
        .is_none());
    for name in FEDERATED_CARDS {
        let card = card(&json_file(name));
        assert!(
            card.get("scope").is_none(),
            "{name} must not invent scope for the paired call"
        );
    }
}

#[test]
fn pending_cards_offer_the_filed_choices_with_reader_gated_once() {
    let cases = LOCAL_PENDING
        .into_iter()
        .map(|name| (name, "filing.json"))
        .chain(
            SINGLE_RECIPIENT_CARDS
                .into_iter()
                .map(|name| (name, "single-recipient-filing.json")),
        )
        .chain(
            FEDERATED_CARDS
                .into_iter()
                .map(|name| (name, "federated-filing.json")),
        );
    for (name, filing_name) in cases {
        let sample = json_file(name);
        let filing = json_file(filing_name);
        let mut expected = filing["params"]["options"].clone();
        assert_eq!(expected.as_array().unwrap().len(), 2, "{filing_name}");
        let declares_once = sample["params"]["clientFeatures"]
            .as_array()
            .unwrap()
            .iter()
            .any(|feature| feature == "transient-preview-once");
        if !declares_once {
            for option in expected.as_array_mut().unwrap() {
                option.as_object_mut().unwrap().remove("once");
            }
        }
        let card = card(&sample);
        assert_eq!(card["options"], expected, "{name}");
        assert_eq!(
            card["transientPreview"].get("complete").is_some(),
            declares_once,
            "{name} preview completeness must follow the reader declaration"
        );
        for option in card["options"].as_array().unwrap() {
            if let Some(once) = option.get("once") {
                assert_eq!(once, &json!(true), "{name}");
                assert!(declares_once, "{name} served once without opt-in");
            }
        }
    }
}

#[test]
fn preview_text_is_exact_and_addresses_stay_out_of_card_reads() {
    let addresses = [
        "fixture@example.test",
        "zoe@example.com",
        "sam@example.com",
        "lee@example.com",
    ];
    for (filing_name, open_name, addresses) in [
        ("filing.json", "phone-preview-open.json", &addresses[..]),
        (
            "single-recipient-filing.json",
            "single-recipient-phone-preview-open.json",
            &addresses[..2],
        ),
        (
            "federated-filing.json",
            "federated-phone-preview-open.json",
            &addresses[..],
        ),
    ] {
        let filing = json_file(filing_name);
        let open = json_file(open_name);
        let text = filing["params"]["transient_preview"]["text"]
            .as_str()
            .unwrap();
        assert_eq!(open["reply"]["result"]["text"], text, "{open_name}");
        assert_eq!(
            open["reply"]["result"]["label"], filing["params"]["transient_preview"]["label"],
            "{open_name}"
        );
        for address in addresses {
            assert!(text.contains(address), "recording must contain {address}");
        }
    }

    let root = support::corpus(gmail_send_card::CORPUS);
    for entry in fs::read_dir(root).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if !name.ends_with(".json")
            || matches!(
                name.as_str(),
                "filing.json"
                    | "single-recipient-filing.json"
                    | "federated-filing.json"
                    | "phone-preview-open.json"
                    | "single-recipient-phone-preview-open.json"
                    | "federated-phone-preview-open.json"
            )
        {
            continue;
        }
        let served =
            fs::read_to_string(support::corpus(gmail_send_card::CORPUS).join(&name)).unwrap();
        for address in addresses {
            assert!(
                !served.contains(address),
                "{name} leaks preview address {address}"
            );
        }
    }
}

#[test]
fn single_recipient_preview_has_empty_copy_lines() {
    let open = json_file("single-recipient-phone-preview-open.json");
    let text = open["reply"]["result"]["text"].as_str().unwrap();
    let header: Vec<_> = text.lines().take(4).collect();
    assert_eq!(
        header,
        [
            "From: fixture@example.test",
            "To: zoe@example.com",
            "Cc: ",
            "Bcc: "
        ]
    );
}
