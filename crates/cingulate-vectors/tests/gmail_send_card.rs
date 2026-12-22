#[allow(dead_code)]
#[path = "support/permissions_email_scope.rs"]
mod email;
#[path = "support/gmail_send_card.rs"]
mod gmail_send_card;
#[path = "support/mail_send_card.rs"]
mod mail_send_card;
#[path = "support/permissions.rs"]
mod served_permissions;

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

use std::{collections::BTreeMap, fs};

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

const ALWAYS_PENDING_WITH_FEATURE: [&str; 3] = [
    "always-allow-phone-get.json",
    "always-allow-paired-desktop-get.json",
    "always-allow-local-desktop-get.json",
];
const ALWAYS_SETTLED_CARDS: [&str; 3] = [
    "always-allow-phone-answer.json",
    "always-allow-local-desktop-answer.json",
    "always-allow-phone-answer-send.json",
];

fn json_file(corpus: &str, name: &str) -> Value {
    serde_json::from_slice(&fs::read(support::corpus(corpus).join(name)).unwrap()).unwrap()
}

fn card(sample: &Value) -> Value {
    let result = &sample["reply"]["result"];
    match sample["method"].as_str().unwrap() {
        "consent.list_pending" => result["records"][0].clone(),
        "consent.answer" => result["elicitation"].clone(),
        _ => result.clone(),
    }
}

fn declares(sample: &Value, feature: &str) -> bool {
    sample["params"]["clientFeatures"]
        .as_array()
        .unwrap()
        .iter()
        .any(|value| value == feature)
}

fn option_ids(card: &Value) -> Vec<&str> {
    card["options"]
        .as_array()
        .unwrap()
        .iter()
        .map(|option| option["id"].as_str().unwrap())
        .collect()
}

fn versions() -> [gmail_send_card::Version; 2] {
    [gmail_send_card::V1, gmail_send_card::V2]
}

#[tokio::test]
async fn gmail_send_card_samples_match_the_live_handler() {
    for version in versions() {
        let root = support::corpus(version.corpus);
        for (name, bytes) in version.generate().await {
            let recorded = fs::read(root.join(&name))
                .unwrap_or_else(|error| panic!("{}: {name}: {error}", version.corpus));
            assert_eq!(
                recorded, bytes,
                "{}/{} differs from the live handler",
                version.corpus, name
            );
        }
    }
}

#[test]
fn filings_match_the_recorded_requests() {
    for version in versions() {
        let recording = version.recording();
        for (file, carrier) in [
            ("filing.json", "local"),
            ("single-recipient-filing.json", "local_single_recipient"),
            ("federated-filing.json", "paired"),
        ] {
            assert_eq!(
                json_file(version.corpus, file),
                recording["consent_request"][carrier],
                "{file} must use the recorded consent request unchanged"
            );
        }
        if let Some(always) = version.always_allow_recording() {
            assert_eq!(
                json_file(version.corpus, "always-allow-filing.json"),
                always["consent_request"],
                "always-allow-filing.json must use always-allow.json's request unchanged"
            );
            let reply = json_file(version.corpus, "always-allow-filing-reply.json");
            assert!(reply["result"]["elicitation_id"].as_str().is_some());
        }
    }
}

#[test]
fn served_scope_matches_the_filing_on_every_route() {
    for version in versions() {
        let corpus = version.corpus;
        let filing = json_file(corpus, "filing.json");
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
            let card = card(&json_file(corpus, name));
            assert_eq!(
                card.get("scope"),
                Some(&filed_scope),
                "{name} must preserve scope and its key spelling"
            );
        }

        assert!(json_file(corpus, "federated-filing.json")["params"]
            .get("scope")
            .is_none());
        for name in FEDERATED_CARDS {
            let card = card(&json_file(corpus, name));
            assert!(
                card.get("scope").is_none(),
                "{name} must not invent scope for the paired call"
            );
        }

        if version.always_allow_recording().is_some() {
            assert_eq!(
                json_file(corpus, "always-allow-filing.json")["params"]["scope"],
                filed_scope
            );
            for name in ALWAYS_PENDING_WITH_FEATURE
                .into_iter()
                .chain(["always-allow-phone-get-without-option-presence.json"])
                .chain(ALWAYS_SETTLED_CARDS)
            {
                let card = card(&json_file(corpus, name));
                assert_eq!(
                    card.get("scope"),
                    Some(&filed_scope),
                    "{name} must preserve scope"
                );
            }
        }
    }
}

#[test]
fn pending_cards_offer_the_filed_choices_with_reader_gated_once() {
    for version in versions() {
        let corpus = version.corpus;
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
            let sample = json_file(corpus, name);
            let filing = json_file(corpus, filing_name);
            let mut expected = filing["params"]["options"].clone();
            assert_eq!(expected.as_array().unwrap().len(), 2, "{filing_name}");
            let has_once = declares(&sample, "transient-preview-once");
            if !has_once {
                for option in expected.as_array_mut().unwrap() {
                    option.as_object_mut().unwrap().remove("once");
                }
            }
            let card = card(&sample);
            assert_eq!(card["options"], expected, "{name}");
            assert_eq!(
                card["transientPreview"].get("complete").is_some(),
                has_once,
                "{name} preview completeness must follow the reader declaration"
            );
            for option in card["options"].as_array().unwrap() {
                if let Some(once) = option.get("once") {
                    assert_eq!(once, &json!(true), "{name}");
                    assert!(has_once, "{name} served once without opt-in");
                }
            }
        }
    }
}

#[test]
fn always_allow_options_follow_option_presence_feature() {
    let corpus = gmail_send_card::V2.corpus;
    let filing = json_file(corpus, "always-allow-filing.json");
    let filed_options = filing["params"]["options"].as_array().unwrap();

    for name in ALWAYS_PENDING_WITH_FEATURE {
        let sample = json_file(corpus, name);
        assert!(declares(&sample, "option-presence"), "{name}");
        assert!(declares(&sample, "transient-preview-once"), "{name}");
        let card = card(&sample);
        assert_eq!(card["options"], json!(filed_options), "{name}");
        assert_eq!(
            option_ids(&card),
            ["approve", "always_exact", "deny"],
            "{name}"
        );
        assert_eq!(card["options"][1]["require_presence"], true, "{name}");
        assert!(card.get("requirePresence").is_none(), "{name}");
        for option in card["options"].as_array().unwrap() {
            if option["id"] != "always_exact" {
                assert!(option.get("require_presence").is_none(), "{name}");
            }
        }
    }

    // Without `option-presence`, the option that asks for its own check is left
    // out and the one-press Send and decline choices stay as filed.
    let old = json_file(
        corpus,
        "always-allow-phone-get-without-option-presence.json",
    );
    assert!(!declares(&old, "option-presence"));
    assert!(declares(&old, "transient-preview-once"));
    let old_card = card(&old);
    assert_eq!(option_ids(&old_card), ["approve", "deny"], "{old}");
    assert_eq!(old_card["options"].as_array().unwrap().len(), 2, "{old}");
    assert_eq!(
        old_card["options"],
        json!([filed_options[0].clone(), filed_options[2].clone()]),
        "{old}"
    );
    for option in old_card["options"].as_array().unwrap() {
        assert!(option.get("require_presence").is_none(), "{old}");
    }

    // Settled cards list every filed option to every app, without the member.
    for name in ALWAYS_SETTLED_CARDS {
        let card = card(&json_file(corpus, name));
        assert_eq!(
            option_ids(&card),
            ["approve", "always_exact", "deny"],
            "{name}"
        );
        for option in card["options"].as_array().unwrap() {
            assert!(option.get("require_presence").is_none(), "{name}");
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
    for (version, label) in [
        (gmail_send_card::V1, "What it sends"),
        (gmail_send_card::V2, "Email"),
    ] {
        let corpus = version.corpus;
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
            let filing = json_file(corpus, filing_name);
            let open = json_file(corpus, open_name);
            let text = filing["params"]["transient_preview"]["text"]
                .as_str()
                .unwrap();
            assert_eq!(open["reply"]["result"]["text"], text, "{open_name}");
            assert_eq!(open["reply"]["result"]["label"], label, "{open_name}");
            assert_eq!(
                open["reply"]["result"]["label"], filing["params"]["transient_preview"]["label"],
                "{open_name}"
            );
            for address in addresses {
                assert!(text.contains(address), "recording must contain {address}");
            }
        }

        let always_filing_name = "always-allow-filing.json";
        let always_open_name = "always-allow-phone-preview-open.json";
        let always_label = "Always allow emails to zoe@example.com";
        if version.always_allow_recording().is_some() {
            let open = json_file(corpus, always_open_name);
            let text = json_file(corpus, always_filing_name)["params"]["transient_preview"]["text"]
                .as_str()
                .unwrap()
                .to_owned();
            assert_eq!(open["reply"]["result"]["text"], text, "{always_open_name}");
            assert_eq!(
                open["reply"]["result"]["label"], label,
                "{always_open_name}"
            );
            assert!(text.contains("fixture@example.test"));
            assert!(text.contains("zoe@example.com"));
        }

        let root = support::corpus(corpus);
        for entry in fs::read_dir(&root).unwrap() {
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
                        | "always-allow-filing.json"
                        | "always-allow-phone-preview-open.json"
                )
            {
                continue;
            }
            let served = fs::read_to_string(root.join(&name)).unwrap();
            for address in addresses {
                if name.starts_with("always-allow-") {
                    // `zoe@example.com` is part of the always-allow option's own
                    // label, never served from the preview text.
                    if address == "zoe@example.com" {
                        assert!(
                            !served.replace(always_label, "").contains(address),
                            "{name} leaks preview address {address} outside the option label"
                        );
                    } else {
                        assert!(
                            !served.contains(address),
                            "{name} leaks preview address {address}"
                        );
                    }
                } else {
                    assert!(
                        !served.contains(address),
                        "{name} leaks preview address {address}"
                    );
                }
            }
        }
    }
}

#[test]
fn single_recipient_preview_copy_lines_follow_the_version() {
    for (version, keeps_empty_lines) in [(gmail_send_card::V1, true), (gmail_send_card::V2, false)]
    {
        let open = json_file(version.corpus, "single-recipient-phone-preview-open.json");
        let text = open["reply"]["result"]["text"].as_str().unwrap();
        if keeps_empty_lines {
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
        } else {
            // `email-send-v1.4` omits `Cc` and `Bcc` lines when nobody is in them.
            let header: Vec<_> = text.lines().take(3).collect();
            assert_eq!(
                header,
                [
                    "From: fixture@example.test",
                    "To: zoe@example.com",
                    "Subject: Status"
                ]
            );
            assert!(!text.lines().any(|line| {
                line.starts_with("Cc:") || line.starts_with("Bcc:") || line.starts_with("cc:")
            }));
            assert!(!text.contains("Cc:"));
            assert!(!text.contains("Bcc:"));
        }
    }
}

#[test]
fn always_allow_unverified_answer_stays_pending() {
    let corpus = gmail_send_card::V2.corpus;
    let sample = json_file(corpus, "always-allow-phone-answer-unverified.json");
    assert_eq!(sample["method"], "consent.answer");
    assert_eq!(sample["params"]["choiceId"], "always_exact");
    assert!(declares(&sample, "option-presence"));
    assert!(sample["params"].get("userPresence").is_none());
    assert!(sample["params"]["previewChallenge"].is_string());
    let result = &sample["reply"]["result"];
    assert_eq!(result["ok"], false);
    assert_eq!(result["code"], "elicitation_presence_required");
    assert_eq!(result["elicitation"]["state"], "pending");
    assert!(result["elicitation"].get("presence").is_none());
}

#[test]
fn always_allow_verified_answer_and_requester_read_match_the_recording() {
    let corpus = gmail_send_card::V2.corpus;
    let version = gmail_send_card::V2;
    let always = version.always_allow_recording().unwrap();
    let open = json_file(corpus, "always-allow-phone-preview-open.json");
    let answer = json_file(corpus, "always-allow-phone-answer.json");

    assert_eq!(answer["params"]["choiceId"], "always_exact");
    assert_eq!(answer["params"]["userPresence"], "verified");
    assert!(declares(&answer, "option-presence"));
    assert_eq!(
        answer["params"]["previewChallenge"], open["reply"]["result"]["challenge"],
        "the phone answer must carry the challenge from phone-preview-open"
    );
    let result = &answer["reply"]["result"];
    assert_eq!(result["ok"], true);
    assert_eq!(result["elicitation"]["answeredChoiceId"], "always_exact");
    assert_eq!(result["elicitation"]["presence"], "verified");

    let requester_get = json_file(corpus, "always-allow-requester-get.json");
    assert_eq!(requester_get["method"], "consent.get");
    let read = &requester_get["reply"]["result"];
    assert_eq!(
        read["answered_choice_id"],
        always["answer"]["answered_choice_id"]
    );
    assert_eq!(read["presence"], always["answer"]["presence"]);
    assert_eq!(read["answered_choice_id"], "always_exact");
    assert_eq!(read["presence"], "verified");
}

#[test]
fn always_allow_local_desktop_asks_daemon_with_option_label() {
    let corpus = gmail_send_card::V2.corpus;
    let filing = json_file(corpus, "always-allow-filing.json");
    let option_label = &filing["params"]["options"][1]["label"];
    let sample = json_file(corpus, "always-allow-local-desktop-answer.json");

    assert_eq!(sample["route"], "local_desktop");
    assert_eq!(sample["method"], "consent.answer");
    assert_eq!(sample["params"]["choiceId"], "always_exact");
    assert!(declares(&sample, "option-presence"));
    assert!(sample["params"]["previewChallenge"].is_string());
    assert!(
        sample["params"].get("userPresence").is_none(),
        "Desktop sends no userPresence; Approvals runs the check with the daemon"
    );

    assert_eq!(sample["reply"]["result"]["ok"], true);
    assert_eq!(
        sample["reply"]["result"]["elicitation"]["answeredChoiceId"],
        "always_exact"
    );
    assert_eq!(
        sample["reply"]["result"]["elicitation"]["presence"],
        "verified"
    );

    let question = &sample["operator_confirm"];
    assert_eq!(question["op"], "operator.confirm");
    assert_eq!(question["summary"], *option_label);
    assert_eq!(
        question["summary"],
        "Always allow emails to zoe@example.com"
    );
}

#[test]
fn always_allow_phone_send_is_one_press_without_presence() {
    let corpus = gmail_send_card::V2.corpus;
    let sample = json_file(corpus, "always-allow-phone-answer-send.json");
    assert_eq!(sample["method"], "consent.answer");
    assert_eq!(sample["params"]["choiceId"], "approve");
    assert!(sample["params"].get("userPresence").is_none());
    assert!(sample["params"]["previewChallenge"].is_string());
    let result = &sample["reply"]["result"];
    assert_eq!(result["ok"], true);
    assert_eq!(result["elicitation"]["answeredChoiceId"], "approve");
    assert!(result["elicitation"].get("presence").is_none());
}

#[tokio::test]
async fn saved_email_rule_lists_unchanged_with_email_scope() {
    let version = gmail_send_card::V2;
    let always = version.always_allow_recording().unwrap();
    let grants = always["permissions_list"]["reply"]["result"]["grants"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(grants.len(), 1);
    let module = grants[0]["module"].as_str().unwrap();
    assert_eq!(module, "plexus");
    let handler = email::handler(BTreeMap::from([("plexus", grants.clone())]));

    let with_feature = email::list(&handler, email::opted_in()).await.unwrap();
    let modules = with_feature["modules"].as_array().unwrap();
    assert_eq!(modules.len(), 1);
    assert_eq!(modules[0]["module"], module);
    assert_eq!(modules[0]["status"], "ok");
    assert_eq!(
        modules[0]["grants"],
        json!(grants),
        "an email-scope reader must get the saved rule unchanged"
    );

    let without_feature = email::list(&handler, json!({})).await.unwrap();
    let legacy_modules = without_feature["modules"].as_array().unwrap();
    assert_eq!(legacy_modules.len(), 1);
    let mut stripped = grants.clone();
    for row in &mut stripped {
        assert!(row.get("email_scope").is_some());
        row.as_object_mut().unwrap().remove("email_scope");
    }
    assert_eq!(
        legacy_modules[0]["grants"],
        json!(stripped),
        "a reader without email-scope gets the same rule without email_scope"
    );
}
