//! Temporary previews on generic consent cards: filing, marker-only reads,
//! per-device challenges, settlement and restart.

use super::*;
use sha2::{Digest, Sha256};

const FEATURE: &str = "transient-preview";
const TEXT: &str = "To: \"Zoë\" <zoe@example.com>\nSubject: Café\tplans\n\nSee you — ünder the ☂.";

fn preview_body(text: &str) -> Value {
    let mut body = body();
    body["transient_preview"] = json!({"label": "Draft", "text": text});
    body
}

fn send_filing() -> Value {
    let mut body = preview_body(TEXT);
    body["transient_preview"]["label"] = json!("Email");
    body["transient_preview"]["complete"] = json!(true);
    body["options"] = json!([
        {"id": "send", "label": "Send", "effect": "grant", "once": true},
        {"id": "deny", "label": "Don't send", "effect": "decline"}
    ]);
    body
}

fn once_features() -> Value {
    json!([FEATURE, "transient-preview-once"])
}

/// Computed here from the definition rather than by the code under test:
/// SHA-256 of the RFC 8785 bytes of `{"label":…,"text":…}`.
fn digest(label: &str, text: &str) -> String {
    let canonical = serde_jcs::to_vec(&json!({"label": label, "text": text})).unwrap();
    format!("{:x}", Sha256::digest(canonical))
}

fn features() -> Value {
    json!([FEATURE])
}

fn second_phone() -> Stamp {
    bound_surface(
        Principal::Reserved {
            module_id: "callosum".into(),
        },
        "fed-phone:fedcba9876543210fedcba9876543210",
    )
}

async fn get(f: &Fixture, stamp: &Stamp, id: &str) -> Value {
    ok(
        &f.handler,
        stamp,
        "consent.get",
        json!({"elicitationId": id, "clientFeatures": features()}),
    )
    .await
}

async fn open(f: &Fixture, stamp: &Stamp, id: &str) -> Value {
    ok(
        &f.handler,
        stamp,
        "consent.preview_open",
        json!({"elicitationId": id, "clientFeatures": features()}),
    )
    .await
}

async fn answer(
    f: &Fixture,
    stamp: &Stamp,
    id: &str,
    choice: &str,
    challenge: Option<&Value>,
) -> Value {
    let mut params = json!({"elicitationId": id, "choiceId": choice, "clientFeatures": features()});
    if let Some(challenge) = challenge {
        params["previewChallenge"] = challenge.clone();
    }
    ok(&f.handler, stamp, "consent.answer", params).await
}

fn assert_pending_refusal(reply: &Value, code: &str) {
    assert_eq!(reply["ok"], false, "{reply}");
    assert_eq!(reply["code"], code, "{reply}");
    assert_eq!(reply["elicitation"]["state"], "pending", "{reply}");
}

#[tokio::test]
async fn send_once_readers_get_different_projections_and_list_revisions() {
    let f = Fixture::open(Some("m1")).await;
    let id = f.request(&direct(), send_filing()).await;
    let stored: String = f
        .db()
        .query_row(
            "SELECT record_json FROM elicitation_records WHERE elicitation_id=?1",
            [&id],
            |row| row.get(0),
        )
        .unwrap();
    let record: Value = serde_json::from_str(&stored).unwrap();
    assert_eq!(record["request"]["preview_complete"], true);
    assert_eq!(record["request"]["options"][0]["once"], true);
    assert_eq!(record["request"]["preview_digest"], digest("Email", TEXT));
    assert!(
        !stored.contains("Café") && !stored.contains("Email"),
        "{stored}"
    );
    assert_eq!(f.get(&id).await["preview_digest"], digest("Email", TEXT));

    for reader in [paired_phone(), paired_desktop(), local_desktop()] {
        let old = get(&f, &reader, &id).await;
        assert_eq!(
            old["transientPreview"],
            json!({"label": "Email", "bytes": TEXT.len()})
        );
        assert!(old["options"][0].get("once").is_none());
        let new = ok(
            &f.handler,
            &reader,
            "consent.get",
            json!({
                "elicitationId": id, "clientFeatures": once_features(),
            }),
        )
        .await;
        let mut expected = old.clone();
        expected["transientPreview"]["complete"] = json!(true);
        expected["options"][0]["once"] = json!(true);
        assert_eq!(new, expected);

        let old_list = ok(
            &f.handler,
            &reader,
            "consent.list_pending",
            json!({"clientFeatures": features()}),
        )
        .await;
        assert_eq!(old_list["records"], json!([old]));
        let new_list = ok(
            &f.handler,
            &reader,
            "consent.list_pending",
            json!({
                "clientFeatures": once_features(), "if_revision": old_list["revision"],
            }),
        )
        .await;
        assert_eq!(new_list["records"], json!([new]));
        assert_ne!(old_list["revision"], new_list["revision"]);
        let unchanged = ok(
            &f.handler,
            &reader,
            "consent.list_pending",
            json!({
                "clientFeatures": once_features(), "if_revision": new_list["revision"],
            }),
        )
        .await;
        assert_eq!(
            unchanged,
            json!({"unchanged": true, "revision": new_list["revision"]})
        );
    }
    f.unchanged_error(
        &paired_phone(),
        "consent.get",
        json!({
            "elicitationId": id, "clientFeatures": ["transient-preview-once"],
        }),
        "elicitation_not_found",
    )
    .await;
}

#[tokio::test]
async fn changing_either_preview_flag_replaces_the_pending_card() {
    let f = Fixture::open(Some("m1")).await;
    let mut filing = send_filing();
    filing["dedup_key"] = json!("same-email");
    let first = f.request(&direct(), filing.clone()).await;
    assert_eq!(first, f.request(&direct(), filing.clone()).await);
    filing["options"][0].as_object_mut().unwrap().remove("once");
    let complete = f.request(&direct(), filing.clone()).await;
    assert_ne!(complete, first);
    assert_eq!(f.get(&first).await["state"], "withdrawn");
    let card = ok(
        &f.handler,
        &paired_phone(),
        "consent.get",
        json!({
            "elicitationId": complete, "clientFeatures": once_features(),
        }),
    )
    .await;
    assert_eq!(card["transientPreview"]["complete"], true);
    assert!(card["options"][0].get("once").is_none());
    filing["transient_preview"]
        .as_object_mut()
        .unwrap()
        .remove("complete");
    let ordinary = f.request(&direct(), filing).await;
    assert_ne!(ordinary, complete);
    assert_eq!(f.get(&complete).await["state"], "withdrawn");
    let card = ok(
        &f.handler,
        &paired_phone(),
        "consent.get",
        json!({
            "elicitationId": ordinary, "clientFeatures": once_features(),
        }),
    )
    .await;
    assert_eq!(
        card["transientPreview"],
        json!({"label": "Email", "bytes": TEXT.len()})
    );
    assert!(card["options"][0].get("once").is_none());
}

/// A newer module may file an effect that this version doesn't know. Such a
/// choice still allows something, so the text must have been opened.
#[tokio::test]
async fn a_choice_with_an_unknown_effect_needs_the_opened_preview() {
    let f = Fixture::open(Some("m1")).await;
    let mut filing = preview_body(TEXT);
    filing["options"] = json!([
        {"id": "send", "label": "Send", "effect": "grant"},
        {"id": "always", "label": "Always send", "effect": "grant_always"},
        {"id": "deny", "label": "Don't send", "effect": "decline"}
    ]);
    let id = f.request(&direct(), filing).await;
    let phone = paired_phone();
    let missing = answer(&f, &phone, &id, "always", None).await;
    assert_pending_refusal(&missing, "elicitation_preview_required");
    let challenge = open(&f, &phone, &id).await["challenge"].clone();
    let accepted = answer(&f, &phone, &id, "always", Some(&challenge)).await;
    assert_eq!(accepted["ok"], true, "{accepted}");
}

#[tokio::test]
async fn send_once_requires_a_device_challenge_and_never_waives_presence() {
    let f = Fixture::open(Some("m1")).await;
    let mut filing = send_filing();
    filing["require_presence"] = json!(true);
    let id = f.request(&direct(), filing).await;
    let phone = paired_phone();
    let mut params =
        json!({"elicitationId": id, "clientFeatures": once_features(), "choiceId": "send"});
    let missing = ok(&f.handler, &phone, "consent.answer", params.clone()).await;
    assert_pending_refusal(&missing, "elicitation_preview_required");
    let opened = ok(
        &f.handler,
        &phone,
        "consent.preview_open",
        json!({
            "elicitationId": id, "clientFeatures": once_features(),
        }),
    )
    .await;
    let challenge = opened["challenge"].as_str().unwrap();
    params["previewChallenge"] = json!(challenge);
    let wrong = ok(
        &f.handler,
        &second_phone(),
        "consent.answer",
        params.clone(),
    )
    .await;
    assert_pending_refusal(&wrong, "elicitation_card_changed");
    let no_presence = ok(&f.handler, &phone, "consent.answer", params.clone()).await;
    assert_pending_refusal(&no_presence, "elicitation_presence_required");
    params.as_object_mut().unwrap().remove("previewChallenge");
    params["choiceId"] = json!("deny");
    let declined = ok(&f.handler, &phone, "consent.answer", params).await;
    assert_eq!(declined["ok"], true);
    assert_eq!(declined["elicitation"]["answeredChoiceId"], "deny");
    for reply in [missing, wrong, no_presence, declined] {
        assert!(reply["elicitation"]["transientPreview"]
            .get("complete")
            .is_none());
        assert!(reply["elicitation"]["options"][0].get("once").is_none());
        let encoded = reply.to_string();
        assert!(!encoded.contains("Café") && !encoded.contains(challenge));
    }
}

#[tokio::test]
async fn send_once_watch_replays_with_current_features_and_keeps_removal_ids() {
    fn watch(
        f: &Fixture,
        features: Value,
        cursor: Value,
    ) -> (
        tokio::task::JoinHandle<HandlerOutcome>,
        mpsc::UnboundedReceiver<Value>,
    ) {
        let (send, items) = mpsc::unbounded_channel();
        let handler = f.handler.clone();
        let request = serde_json::to_vec(&json!({"method": "consent.watch_pending", "params": {
            "cursor": cursor, "clientFeatures": features,
        }}))
        .unwrap();
        let task = tokio::spawn(async move {
            handler
                .handle_watch_stamped(&paired_phone(), &request, &OperatorWatch(send))
                .await
        });
        (task, items)
    }

    let f = Fixture::open(Some("m1")).await;
    let (initial, mut items) = watch(&f, features(), Value::Null);
    assert_eq!(
        next_operator_item(&mut items).await,
        json!({"type": "reread"})
    );
    f.request(&direct(), body()).await;
    let before = next_operator_item(&mut items).await["cursor"].clone();
    let id = f.request(&direct(), send_filing()).await;
    let old = next_operator_item(&mut items).await;
    assert!(old["card"]["options"][0].get("once").is_none());
    initial.abort();

    let (new, mut items) = watch(&f, once_features(), before);
    let replayed = next_operator_item(&mut items).await;
    let mut expected = old;
    expected["card"]["transientPreview"]["complete"] = json!(true);
    expected["card"]["options"][0]["once"] = json!(true);
    assert_eq!(replayed, expected);

    assert_eq!(
        answer(&f, &paired_phone(), &id, "deny", None).await["ok"],
        true
    );
    let settled = next_operator_item(&mut items).await;
    assert!(settled["card"].get("transientPreview").is_none());
    assert!(settled["card"]["options"][0].get("once").is_none());
    new.abort();

    // Exercise the same delete trigger retention uses, then replay its row.
    f.db()
        .execute(
            "DELETE FROM elicitation_records WHERE elicitation_id=?1",
            [&id],
        )
        .unwrap();
    for declared in [features(), once_features()] {
        let (replay, mut items) = watch(&f, declared, settled["cursor"].clone());
        let removed = next_operator_item(&mut items).await;
        assert_eq!(removed["type"], "removed");
        assert_eq!(removed["elicitation_id"], id);
        replay.abort();
    }
}

#[tokio::test]
async fn send_once_filing_refusals_name_fields_without_preview_content() {
    type Case = (fn(&mut Value), &'static str);
    let cases: [Case; 10] = [
        (
            |b| b["transient_preview"]["complete"] = json!(false),
            "transient_preview.complete must be true or omitted",
        ),
        (
            |b| b["transient_preview"]["complete"] = json!(TEXT),
            "transient_preview.complete must be true or omitted",
        ),
        (
            |b| b["options"][0]["once"] = json!(false),
            "options[].once must be true or omitted",
        ),
        (
            |b| b["options"][0]["once"] = json!("Email"),
            "options[].once must be true or omitted",
        ),
        (
            |b| {
                b["kind"] = json!("package");
                b.as_object_mut().unwrap().remove("transient_preview");
            },
            "options[].once requires consent kind",
        ),
        (
            |b| {
                b["options"].as_array_mut().unwrap().push(
                    json!({"id": "another", "label": "Another", "effect": "grant", "once": true}),
                )
            },
            "at most one option may carry options[].once",
        ),
        (
            |b| {
                b["options"][0].as_object_mut().unwrap().remove("once");
                b["options"][1]["once"] = json!(true);
            },
            "options[].once requires effect grant",
        ),
        (
            |b| {
                b.as_object_mut().unwrap().remove("transient_preview");
            },
            "options[].once requires transient_preview.complete: true",
        ),
        (
            |b| {
                b["transient_preview"]
                    .as_object_mut()
                    .unwrap()
                    .remove("complete");
            },
            "options[].once requires transient_preview.complete: true",
        ),
        (
            |b| b["preview_complete"] = json!(true),
            "preview_complete is set by Approvals; file transient_preview.complete instead",
        ),
    ];
    let f = Fixture::open(Some("m1")).await;
    for (mutate, expected) in cases {
        let mut filing = send_filing();
        mutate(&mut filing);
        let message = f
            .unchanged_error(
                &direct(),
                "consent.request",
                filing,
                "elicitation_invalid_request",
            )
            .await;
        assert_eq!(message, expected);
        assert!(!message.contains("Café") && !message.contains("Email"));
    }
}

#[tokio::test]
async fn filing_stores_only_the_digest_and_operator_reads_carry_only_the_marker() {
    let f = Fixture::open(Some("m1")).await;
    let id = f.request(&direct(), preview_body(TEXT)).await;

    let requester = f.get(&id).await;
    assert_eq!(requester["preview_digest"], digest("Draft", TEXT));
    assert!(requester.get("transient_preview").is_none());
    assert!(requester.get("preview").is_none());
    assert!(!requester.to_string().contains("Café"));

    for reader in [paired_phone(), paired_desktop(), local_desktop()] {
        let card = get(&f, &reader, &id).await;
        assert_eq!(
            card["transientPreview"],
            json!({"label": "Draft", "bytes": TEXT.len()})
        );
        assert!(card.get("previewDigest").is_none(), "{card}");
        assert!(card.get("preview_digest").is_none(), "{card}");
        assert!(!card.to_string().contains("Café"), "{card}");
        let list = ok(
            &f.handler,
            &reader,
            "consent.list_pending",
            json!({"clientFeatures": features()}),
        )
        .await;
        assert_eq!(list["records"], json!([card]));
        assert!(list["revision"]
            .as_str()
            .unwrap()
            .ends_with(":transient-preview"));
    }

    let stored: String = f
        .db()
        .query_row(
            "SELECT record_json FROM elicitation_records WHERE elicitation_id=?1",
            [&id],
            |row| row.get(0),
        )
        .unwrap();
    assert!(stored.contains(&digest("Draft", TEXT)));
    assert!(
        !stored.contains("Café") && !stored.contains("Draft"),
        "{stored}"
    );
}

#[tokio::test]
async fn readers_without_the_feature_neither_see_nor_answer_the_card() {
    let f = Fixture::open(Some("m1")).await;
    let id = f.request(&direct(), preview_body(TEXT)).await;
    let plain = f.request(&direct(), body()).await;
    let old = json!({"clientFeatures": ["option-group"]});
    let list = ok(
        &f.handler,
        &paired_phone(),
        "consent.list_pending",
        old.clone(),
    )
    .await;
    let ids: Vec<_> = list["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|card| card["elicitationId"].clone())
        .collect();
    assert_eq!(ids, [json!(plain)]);
    f.unchanged_error(
        &paired_phone(),
        "consent.get",
        json!({"elicitationId": id, "clientFeatures": ["option-group"]}),
        "elicitation_not_found",
    )
    .await;
    for choice in ["allow_once", "deny"] {
        f.unchanged_error(
            &paired_phone(),
            "consent.answer",
            json!({"elicitationId": id, "choiceId": choice}),
            "elicitation_transient_preview_required",
        )
        .await;
    }
    f.unchanged_error(
        &paired_phone(),
        "consent.preview_open",
        json!({"elicitationId": id, "clientFeatures": ["option-group"]}),
        "elicitation_transient_preview_required",
    )
    .await;

    // An old watch skips the card's changes, also its settlement.
    let (send, mut items) = mpsc::unbounded_channel();
    let handler = f.handler.clone();
    let body =
        serde_json::to_vec(&json!({"method": "consent.watch_pending", "params": old})).unwrap();
    let watch = tokio::spawn(async move {
        handler
            .handle_watch_stamped(&paired_phone(), &body, &OperatorWatch(send))
            .await
    });
    assert_eq!(
        next_operator_item(&mut items).await,
        json!({"type": "reread"})
    );
    assert_eq!(
        answer(&f, &paired_phone(), &id, "deny", None).await["ok"],
        true
    );
    let later = f.request(&direct(), body_with_title("later")).await;
    let item = next_operator_item(&mut items).await;
    assert_eq!(item["card"]["elicitationId"], later, "{item}");
    watch.abort();
}

fn body_with_title(title: &str) -> Value {
    let mut body = body();
    body["title"] = json!(title);
    body
}

#[tokio::test]
async fn a_feature_watch_streams_the_marker_and_never_the_text() {
    let f = Fixture::open(Some("m1")).await;
    let (send, mut items) = mpsc::unbounded_channel();
    let handler = f.handler.clone();
    let body = serde_json::to_vec(
        &json!({"method": "consent.watch_pending", "params": {"clientFeatures": features()}}),
    )
    .unwrap();
    let watch = tokio::spawn(async move {
        handler
            .handle_watch_stamped(&paired_desktop(), &body, &OperatorWatch(send))
            .await
    });
    assert_eq!(
        next_operator_item(&mut items).await,
        json!({"type": "reread"})
    );
    let id = f.request(&direct(), preview_body(TEXT)).await;
    let item = next_operator_item(&mut items).await;
    assert_eq!(item["card"]["elicitationId"], id);
    assert_eq!(
        item["card"]["transientPreview"],
        json!({"label": "Draft", "bytes": TEXT.len()})
    );
    assert!(!item.to_string().contains("Café"));
    watch.abort();
}

#[tokio::test]
async fn devices_open_separately_and_each_challenge_binds_its_device() {
    let f = Fixture::open(Some("m1")).await;
    let id = f.request(&direct(), preview_body(TEXT)).await;

    let phone = open(&f, &paired_phone(), &id).await;
    let desktop = open(&f, &paired_desktop(), &id).await;
    let local = open(&f, &local_desktop(), &id).await;
    for opened in [&phone, &desktop, &local] {
        assert_eq!(opened["label"], "Draft");
        assert_eq!(opened["text"], TEXT);
        let challenge = opened["challenge"].as_str().unwrap();
        assert_eq!(challenge.len(), 64);
        assert!(challenge
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_eq!(opened.as_object().unwrap().len(), 3);
    }
    assert_ne!(phone["challenge"], desktop["challenge"]);
    assert_ne!(desktop["challenge"], local["challenge"]);

    // Another device's challenge is refused and leaves the card pending.
    let wrong = answer(
        &f,
        &paired_phone(),
        &id,
        "allow_once",
        Some(&desktop["challenge"]),
    )
    .await;
    assert_pending_refusal(&wrong, "elicitation_card_changed");
    assert!(!wrong
        .to_string()
        .contains(desktop["challenge"].as_str().unwrap()));
    let other_phone = answer(
        &f,
        &second_phone(),
        &id,
        "allow_once",
        Some(&phone["challenge"]),
    )
    .await;
    assert_pending_refusal(&other_phone, "elicitation_card_changed");

    let reopened = open(&f, &paired_phone(), &id).await;
    assert_ne!(reopened["challenge"], phone["challenge"]);

    // The desktop's own challenge is still live and approves.
    let approved = answer(
        &f,
        &paired_desktop(),
        &id,
        "allow_once",
        Some(&desktop["challenge"]),
    )
    .await;
    assert_eq!(approved["ok"], true, "{approved}");
    assert_eq!(approved["alreadyAnswered"], false);
    assert_eq!(approved["elicitation"]["state"], "answered");
    assert!(approved["elicitation"].get("transientPreview").is_none());
    for value in [&phone, &desktop, &local, &reopened] {
        assert!(!approved
            .to_string()
            .contains(value["challenge"].as_str().unwrap()));
    }
    assert!(!approved.to_string().contains("Café"));

    // Settlement drops the text and every challenge.
    f.unchanged_error(
        &paired_phone(),
        "consent.preview_open",
        json!({"elicitationId": id, "clientFeatures": features()}),
        "elicitation_not_pending",
    )
    .await;
    let settled = get(&f, &paired_phone(), &id).await;
    assert!(settled.get("transientPreview").is_none(), "{settled}");
    assert!(settled.get("previewDigest").is_none(), "{settled}");

    // A lost reply's repeat returns the settled record without a challenge
    // check; a different choice conflicts.
    let repeat = answer(
        &f,
        &paired_desktop(),
        &id,
        "allow_once",
        Some(&desktop["challenge"]),
    )
    .await;
    assert_eq!(repeat["ok"], true);
    assert_eq!(repeat["alreadyAnswered"], true);
    let bare_repeat = answer(&f, &paired_phone(), &id, "allow_once", None).await;
    assert_eq!(bare_repeat["alreadyAnswered"], true);
    let conflict = answer(&f, &paired_phone(), &id, "deny", None).await;
    assert_eq!(conflict["code"], "conflict");
}

/// An app may drop the text when its window isn't the active one, and open it again
/// afterwards. The window for the password is such a moment, and the answer that it was
/// for carries the challenge from before.
#[tokio::test]
async fn an_answer_counts_with_any_opening_of_the_same_device() {
    for (openings_after, accepted) in [(1, true), (15, true), (16, false)] {
        let f = Fixture::open(Some("m1")).await;
        let id = f.request(&direct(), preview_body(TEXT)).await;
        let first = open(&f, &local_desktop(), &id).await["challenge"].clone();
        for _ in 0..openings_after {
            assert_ne!(
                open(&f, &local_desktop(), &id).await["challenge"],
                first,
                "each opening has a challenge of its own"
            );
        }
        // Another device can use none of them, and its openings push none of them out.
        let other = answer(&f, &paired_desktop(), &id, "allow_once", Some(&first)).await;
        assert_pending_refusal(&other, "elicitation_card_changed");
        open(&f, &paired_desktop(), &id).await;
        let reply = answer(&f, &local_desktop(), &id, "allow_once", Some(&first)).await;
        if accepted {
            assert_eq!(reply["ok"], true, "{openings_after}: {reply}");
            assert_eq!(reply["elicitation"]["state"], "answered");
        } else {
            assert_pending_refusal(&reply, "elicitation_card_changed");
        }
    }
}

#[tokio::test]
async fn approving_needs_a_challenge_and_declining_takes_none() {
    let f = Fixture::open(Some("m1")).await;
    let id = f.request(&direct(), preview_body(TEXT)).await;
    let missing = answer(&f, &paired_phone(), &id, "allow_once", None).await;
    assert_pending_refusal(&missing, "elicitation_preview_required");
    // Before any open, a guessed challenge is not live.
    let guessed = answer(
        &f,
        &paired_phone(),
        &id,
        "allow_once",
        Some(&json!("0".repeat(64))),
    )
    .await;
    assert_pending_refusal(&guessed, "elicitation_card_changed");

    let opened = open(&f, &paired_phone(), &id).await;
    let message = f
        .unchanged_error(
            &paired_phone(),
            "consent.answer",
            json!({"elicitationId": id, "choiceId": "deny", "clientFeatures": features(),
                   "previewChallenge": opened["challenge"]}),
            "elicitation_invalid_answer",
        )
        .await;
    assert_eq!(
        message,
        "previewChallenge is only valid with an approving choice"
    );
    let message = f
        .unchanged_error(
            &paired_phone(),
            "consent.answer",
            json!({"elicitationId": id, "choiceId": "allow_once", "clientFeatures": features(),
                   "previewChallenge": 7}),
            "elicitation_invalid_answer",
        )
        .await;
    assert_eq!(message, "previewChallenge must be a string");

    let plain = f.request(&direct(), body()).await;
    let message = f
        .unchanged_error(
            &paired_phone(),
            "consent.answer",
            json!({"elicitationId": plain, "choiceId": "allow_once",
                   "previewChallenge": opened["challenge"]}),
            "elicitation_invalid_answer",
        )
        .await;
    assert_eq!(
        message,
        "previewChallenge requires a card with a temporary preview"
    );
    f.unchanged_error(
        &paired_phone(),
        "consent.preview_open",
        json!({"elicitationId": plain, "clientFeatures": features()}),
        "elicitation_invalid_request",
    )
    .await;

    let declined = answer(&f, &paired_phone(), &id, "deny", None).await;
    assert_eq!(declined["ok"], true);
    assert_eq!(declined["elicitation"]["answeredChoiceId"], "deny");
    let late = answer(
        &f,
        &paired_phone(),
        &id,
        "allow_once",
        Some(&opened["challenge"]),
    )
    .await;
    assert_eq!(late["code"], "conflict");
}

#[tokio::test]
async fn identical_text_on_two_cards_does_not_share_challenges() {
    let f = Fixture::open(Some("m1")).await;
    let first = f.request(&direct(), preview_body(TEXT)).await;
    let second = f.request(&direct(), preview_body(TEXT)).await;
    assert_ne!(first, second);
    assert_eq!(
        f.get(&first).await["preview_digest"],
        f.get(&second).await["preview_digest"]
    );
    let opened_first = open(&f, &paired_phone(), &first).await;
    let opened_second = open(&f, &paired_phone(), &second).await;
    let crossed = answer(
        &f,
        &paired_phone(),
        &first,
        "allow_once",
        Some(&opened_second["challenge"]),
    )
    .await;
    assert_pending_refusal(&crossed, "elicitation_card_changed");
    let approved = answer(
        &f,
        &paired_phone(),
        &first,
        "allow_once",
        Some(&opened_first["challenge"]),
    )
    .await;
    assert_eq!(approved["ok"], true);
    assert_eq!(get(&f, &paired_phone(), &second).await["state"], "pending");
}

#[tokio::test]
async fn dedup_refresh_keeps_the_card_only_for_the_same_preview() {
    let f = Fixture::open(Some("m1")).await;
    let mut filing = preview_body(TEXT);
    filing["dedup_key"] = json!("draft-1");
    let id = f.request(&direct(), filing.clone()).await;
    let opened = open(&f, &paired_phone(), &id).await;

    // The same preview keeps the card, its text and the live challenge.
    assert_eq!(f.request(&direct(), filing.clone()).await, id);
    assert_eq!(open(&f, &paired_desktop(), &id).await["text"], TEXT);
    let mut changed = filing.clone();
    changed["transient_preview"]["text"] = json!("a different draft");
    let replacement = f.request(&direct(), changed).await;
    assert_ne!(replacement, id);
    assert_eq!(f.get(&id).await["state"], "withdrawn");
    assert!(f.get(&id).await.get("withdrawn_reason").is_none());
    assert_eq!(
        f.get(&replacement).await["preview_digest"],
        digest("Draft", "a different draft")
    );

    // The withdrawn card's challenge approves neither card.
    let on_new = answer(
        &f,
        &paired_phone(),
        &replacement,
        "allow_once",
        Some(&opened["challenge"]),
    )
    .await;
    assert_pending_refusal(&on_new, "elicitation_card_changed");
    let on_old = answer(
        &f,
        &paired_phone(),
        &id,
        "allow_once",
        Some(&opened["challenge"]),
    )
    .await;
    assert_eq!(on_old["ok"], false);
    assert_eq!(on_old["code"], "conflict");
    assert_eq!(
        open(&f, &paired_phone(), &replacement).await["text"],
        "a different draft"
    );
}

#[tokio::test]
async fn same_text_refile_on_the_same_card_keeps_the_challenge_live() {
    let f = Fixture::open(Some("m1")).await;
    let mut filing = preview_body(TEXT);
    filing["dedup_key"] = json!("draft-2");
    let id = f.request(&direct(), filing.clone()).await;
    let opened = open(&f, &paired_phone(), &id).await;
    assert_eq!(f.request(&direct(), filing).await, id);
    let approved = answer(
        &f,
        &paired_phone(),
        &id,
        "allow_once",
        Some(&opened["challenge"]),
    )
    .await;
    assert_eq!(approved["ok"], true, "{approved}");
}

#[tokio::test]
async fn expiry_drops_the_text_and_challenges() {
    let f = Fixture::open(Some("m1")).await;
    let id = f.request(&direct(), preview_body(TEXT)).await;
    let opened = open(&f, &paired_phone(), &id).await;
    f.clock.set(1_000 + 60_000);
    let late = answer(
        &f,
        &paired_phone(),
        &id,
        "allow_once",
        Some(&opened["challenge"]),
    )
    .await;
    assert_ne!(late["ok"], true, "{late}");
    assert_eq!(f.get(&id).await["state"], "expired");
    f.unchanged_error(
        &paired_phone(),
        "consent.preview_open",
        json!({"elicitationId": id, "clientFeatures": features()}),
        "elicitation_not_pending",
    )
    .await;
}

#[tokio::test]
async fn a_restart_withdraws_pending_preview_cards_with_preview_unavailable() {
    let mut f = Fixture::open(Some("m1")).await;
    let id = f.request(&direct(), preview_body(TEXT)).await;
    let plain = f.request(&direct(), body()).await;
    let opened = open(&f, &paired_phone(), &id).await;
    f.reopen(Some("m1")).await;

    let requester = f.get(&id).await;
    assert_eq!(requester["state"], "withdrawn");
    assert_eq!(requester["withdrawn_reason"], "preview_unavailable");
    assert_eq!(requester["preview_digest"], digest("Draft", TEXT));
    assert_eq!(f.get(&plain).await["state"], "pending");
    assert!(f.get(&plain).await.get("withdrawn_reason").is_none());
    let operator_card = get(&f, &paired_phone(), &id).await;
    assert_eq!(operator_card["state"], "withdrawn");
    assert!(
        operator_card.get("withdrawnReason").is_none(),
        "{operator_card}"
    );
    assert!(
        operator_card.get("withdrawn_reason").is_none(),
        "{operator_card}"
    );
    assert_eq!(f.notice_purposes(&id), ["escalated", "withdrawn"]);
    assert_eq!(f.notice_purposes(&plain), ["escalated"]);

    let after = answer(
        &f,
        &paired_phone(),
        &id,
        "allow_once",
        Some(&opened["challenge"]),
    )
    .await;
    assert_eq!(after["ok"], false);
    assert_eq!(after["code"], "conflict");
    f.unchanged_error(
        &paired_phone(),
        "consent.preview_open",
        json!({"elicitationId": id, "clientFeatures": features()}),
        "elicitation_not_pending",
    )
    .await;
}

#[tokio::test]
async fn only_devices_with_an_identity_can_open_a_preview() {
    let f = Fixture::open(Some("m1")).await;
    let id = f.request(&direct(), preview_body(TEXT)).await;
    for stamp in [operator(), direct()] {
        f.unchanged_error(
            &stamp,
            "consent.preview_open",
            json!({"elicitationId": id, "clientFeatures": features()}),
            "elicitation_operator_required",
        )
        .await;
    }
    f.unchanged_error(
        &paired_phone(),
        "consent.preview_open",
        json!({"elicitationId": id, "clientFeatures": features(), "extra": 1}),
        "elicitation_invalid_request",
    )
    .await;
    f.unchanged_error(
        &paired_phone(),
        "consent.preview_open",
        json!({"elicitationId": "el_999", "clientFeatures": features()}),
        "elicitation_not_found",
    )
    .await;
}

#[tokio::test]
async fn filing_refusals_name_the_field_and_never_quote_the_text() {
    let f = Fixture::open(Some("m1")).await;
    let marker = "REFUSAL-MARKER-41c2";
    let mut both = preview_body(marker);
    both["preview"] = json!({"label": "Draft", "text": marker});
    for (filing, message) in [
        (
            preview_body(""),
            "transient_preview.text must be 1 to 81920 bytes of UTF-8",
        ),
        (
            preview_body(&format!("{marker}{}", "x".repeat(81_920))),
            "transient_preview.text must be 1 to 81920 bytes of UTF-8",
        ),
        (both, "transient_preview and preview are mutually exclusive"),
    ] {
        let refused = f
            .unchanged_error(
                &direct(),
                "consent.request",
                filing,
                "elicitation_invalid_request",
            )
            .await;
        assert_eq!(refused, message);
        assert!(!refused.contains(marker));
    }
    // Exactly 80 KiB of decoded text is accepted, however it is escaped.
    let full = "\"\t".repeat(40_960);
    let id = f.request(&direct(), preview_body(&full)).await;
    assert_eq!(
        get(&f, &paired_phone(), &id).await["transientPreview"]["bytes"],
        81_920
    );
}

/// Captures the tracing output of every test in this binary once installed.
#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Logs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Logs {
    type Writer = Logs;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

fn table_dump(db: &Connection) -> String {
    let tables: Vec<String> = db
        .prepare("SELECT name FROM sqlite_master WHERE type='table'")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let mut dump = String::new();
    for table in tables {
        let mut stmt = db.prepare(&format!("SELECT * FROM \"{table}\"")).unwrap();
        let columns = stmt.column_count();
        let rows = stmt
            .query_map([], |row| {
                Ok((0..columns)
                    .map(|i| format!("{:?}", row.get::<_, SqlValue>(i).unwrap()))
                    .collect::<Vec<_>>()
                    .join("|"))
            })
            .unwrap();
        for row in rows {
            dump.push_str(&row.unwrap());
            dump.push('\n');
        }
    }
    dump
}

#[tokio::test]
async fn preview_text_and_challenges_never_reach_the_store_logs_notices_or_answer_replies() {
    let logs = Logs::default();
    // A global subscriber, not a thread-scoped one: tracing caches whether
    // each log site is enabled, and other tests in this binary that run in
    // parallel without a subscriber could leave the refusal log site cached as
    // disabled. Only this test installs one.
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(logs.clone())
        .finish();
    tracing::subscriber::set_global_default(subscriber).unwrap();

    let marker = "LEAK-MARKER-9d1e5c";
    // The label is shown in operator projections (the card's marker), so
    // replies may carry it; it must still never be stored or logged.
    let label_marker = "LABEL-MARKER-3b7a40";
    let label = format!("Draft {label_marker}");
    let text = format!("To: {marker}@example.com\nSubject: \"{marker}\"\n\tBody {marker} é");
    let filing = |dedup: Option<&str>| {
        let mut body = body();
        body["transient_preview"] = json!({"label": label, "text": text});
        if let Some(key) = dedup {
            body["dedup_key"] = json!(key);
        }
        body
    };
    let mut f = Fixture::open(Some("m1")).await;
    f.db()
        .execute_batch(
            "CREATE TABLE queued_notices(body_json TEXT);
         CREATE TRIGGER keep_queued_notices AFTER INSERT ON access_notices BEGIN
             INSERT INTO queued_notices VALUES (NEW.body_json);
         END;",
        )
        .unwrap();
    let mut challenges = Vec::new();
    let mut replies = Vec::new();
    let mut refusals = Vec::new();

    // Approved after two devices open it, with a lost-reply repeat.
    let approved = f.request(&direct(), filing(Some("leak-a"))).await;
    assert_eq!(f.request(&direct(), filing(Some("leak-a"))).await, approved);
    let phone = open(&f, &paired_phone(), &approved).await;
    let desktop = open(&f, &paired_desktop(), &approved).await;
    assert_eq!(phone["text"], text);
    challenges.extend([phone["challenge"].clone(), desktop["challenge"].clone()]);
    replies.push(
        answer(
            &f,
            &paired_phone(),
            &approved,
            "allow_once",
            Some(&desktop["challenge"]),
        )
        .await,
    );
    replies.push(
        answer(
            &f,
            &paired_phone(),
            &approved,
            "allow_once",
            Some(&json!(marker)),
        )
        .await,
    );
    replies.push(answer(&f, &paired_phone(), &approved, "allow_once", None).await);
    replies.push(
        answer(
            &f,
            &paired_phone(),
            &approved,
            "allow_once",
            Some(&phone["challenge"]),
        )
        .await,
    );
    replies.push(
        answer(
            &f,
            &paired_phone(),
            &approved,
            "allow_once",
            Some(&phone["challenge"]),
        )
        .await,
    );
    replies.push(answer(&f, &paired_desktop(), &approved, "deny", None).await);

    // Declined, with malformed attempts carrying the text and a challenge.
    let declined = f.request(&direct(), filing(None)).await;
    let opened = open(&f, &local_desktop(), &declined).await;
    challenges.push(opened["challenge"].clone());
    for challenge in [
        opened["challenge"].clone(),
        json!(marker),
        json!({"text": marker}),
    ] {
        refusals.push(
            error(
                &f.handler,
                &local_desktop(),
                "consent.answer",
                json!({"elicitationId": declined, "choiceId": "deny",
                       "clientFeatures": features(), "previewChallenge": challenge}),
                "elicitation_invalid_answer",
            )
            .await,
        );
    }
    refusals.push(
        error(
            &f.handler,
            &local_desktop(),
            "consent.answer",
            json!({"elicitationId": declined, "choiceId": marker,
                   "clientFeatures": features(), "previewChallenge": opened["challenge"]}),
            "elicitation_invalid_answer",
        )
        .await,
    );
    replies.push(answer(&f, &local_desktop(), &declined, "deny", None).await);

    // Refused filings that quote the text.
    for oversized in [
        json!({"label": label, "text": format!("{marker}{}", "x".repeat(81_920))}),
        json!({"label": label, "text": text, "extra": marker}),
    ] {
        let mut body = body();
        body["transient_preview"] = oversized;
        refusals.push(
            error(
                &f.handler,
                &direct(),
                "consent.request",
                body,
                "elicitation_invalid_request",
            )
            .await,
        );
    }

    // Replaced by a different preview, expired, and lost on restart.
    let replaced = f.request(&direct(), filing(Some("leak-b"))).await;
    challenges.push(open(&f, &paired_phone(), &replaced).await["challenge"].clone());
    let mut changed = filing(Some("leak-b"));
    changed["transient_preview"]["text"] = json!(format!("{text} v2"));
    let expiring = f.request(&direct(), changed).await;
    challenges.push(open(&f, &paired_phone(), &expiring).await["challenge"].clone());
    f.clock.set(1_000 + 60_000);
    replies.push(
        answer(
            &f,
            &paired_phone(),
            &expiring,
            "allow_once",
            Some(&challenges[4]),
        )
        .await,
    );
    let restarted = f.request(&direct(), filing(None)).await;
    challenges.push(open(&f, &paired_desktop(), &restarted).await["challenge"].clone());
    f.reopen(Some("m1")).await;
    replies.push(
        answer(
            &f,
            &paired_desktop(),
            &restarted,
            "allow_once",
            Some(&challenges[5]),
        )
        .await,
    );
    assert_eq!(
        f.get(&restarted).await["withdrawn_reason"],
        "preview_unavailable"
    );

    let challenges: Vec<String> = challenges
        .iter()
        .map(|challenge| challenge.as_str().unwrap().to_owned())
        .collect();
    let mut secrets = vec![marker.to_owned()];
    secrets.extend(challenges.iter().cloned());

    let db = std::fs::read(&f.path).unwrap();
    let wal = std::fs::read(format!("{}-wal", f.path)).unwrap_or_default();
    let digest = digest(&label, &text);
    // The stored digest proves these bytes hold the cards that were filed.
    assert!(contains(&db, &digest) || contains(&wal, &digest));
    let rows = table_dump(&f.db());
    assert!(rows.contains(&digest));
    let logs = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(
        logs.contains("request refused"),
        "the log capture must work"
    );
    let notices: String = f
        .db()
        .query_row(
            "SELECT group_concat(body_json, char(10)) FROM queued_notices",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let replies = serde_json::to_string(&replies).unwrap();
    let refusals = refusals.join("\n");
    for secret in &secrets {
        assert!(!contains(&db, secret), "database holds {secret}");
        assert!(!contains(&wal, secret), "write-ahead log holds {secret}");
        assert!(
            !rows.contains(secret.as_str()),
            "a stored row holds {secret}"
        );
        assert!(!logs.contains(secret.as_str()), "the log holds {secret}");
        assert!(
            !notices.contains(secret.as_str()),
            "a notice holds {secret}"
        );
        assert!(
            !replies.contains(secret.as_str()),
            "an answer reply holds {secret}"
        );
        assert!(
            !refusals.contains(secret.as_str()),
            "a refusal holds {secret}"
        );
    }
    for (place, bytes) in [
        ("database", db.as_slice()),
        ("write-ahead log", wal.as_slice()),
        ("stored rows", rows.as_bytes()),
        ("log", logs.as_bytes()),
        ("notices", notices.as_bytes()),
        ("refusals", refusals.as_bytes()),
    ] {
        assert!(!contains(bytes, label_marker), "{place} holds the label");
    }
}
