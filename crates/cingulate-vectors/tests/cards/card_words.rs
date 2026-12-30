use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use serde_json::{json, Value};
use subc_protocol::scope::ScopeKind;

use crate::{
    card_words::*,
    support::{owner, stamp, worker, Fixture},
};

mod permission_english;

#[tokio::test]
async fn hidden_option_does_not_leave_its_words_on_the_card() {
    let f = Fixture::open(None).await;
    let id = f.request(&owner(), plugin()).await;
    let app = get(&f, &id, json!([])).await;
    let app = result(&app);
    assert!(app["options"]
        .as_array()
        .unwrap()
        .iter()
        .all(|o| o["id"] != "send"));
    assert!(app["words"]["options"]
        .as_object()
        .unwrap()
        .get("send")
        .is_none());
}

#[tokio::test]
async fn app_without_signing_gets_words_for_the_local_label() {
    let f = Fixture::open(None).await;
    let filing = plugin();
    let id = f.request(&owner(), filing.clone()).await;
    let app = get(&f, &id, json!(["option-presence"])).await;
    let app = result(&app);
    let option = &app["options"][1];
    assert_eq!(option["id"], "always_exact");
    assert_eq!(option["label"], filing["options"][1]["local_label"]);
    assert_eq!(
        app["words"]["options"]["always_exact"],
        json!({
            "label":filing["words"]["options"]["always_exact"]["local_label"]
        })
    );
}

#[tokio::test]
async fn unchanged_words_reach_the_app_byte_for_byte() {
    let f = Fixture::open(None).await;
    let filed = picks();
    let id = f.request(&owner(), filed.clone()).await;
    let app = get(&f, &id, json!([])).await;
    assert_eq!(
        serde_json::to_vec(&result(&app)["words"]).unwrap(),
        serde_json::to_vec(&filed["words"]).unwrap()
    );
}

#[tokio::test]
async fn other_words_under_a_dedup_key_get_a_new_card() {
    let f = Fixture::open(None).await;
    let mut filed = spending();
    let original = f.request(&owner(), filed.clone()).await;
    assert_eq!(f.request(&owner(), filed.clone()).await, original);
    filed["words"]["title"]["code"] = json!("confirm_amount_over_limit");
    let next = f.request(&owner(), filed.clone()).await;
    assert_ne!(next, original);
    let app = get(&f, &next, json!([])).await;
    assert_eq!(result(&app)["words"], filed["words"]);
    let old = get(&f, &original, json!([])).await;
    assert_eq!(result(&old)["state"], "withdrawn");
}

#[tokio::test]
async fn changed_pick_words_require_a_changed_digest_to_keep_the_card() {
    let f = Fixture::open(None).await;
    let mut filed = picks();
    let id = f.request(&owner(), filed.clone()).await;
    filed["words"]["picks"]["calendars"]["label"]["code"] = json!("calendar_section");
    let next = f.request(&owner(), filed.clone()).await;
    assert_ne!(next, id);
    filed["picks_digest"] = json!("example-calendar-list-two");
    filed["words"]["picks"]["calendars"]["label"]["code"] = json!("folder_section");
    assert_eq!(f.request(&owner(), filed.clone()).await, next);
    let app = get(&f, &next, json!([])).await;
    assert_eq!(result(&app)["words"]["picks"], filed["words"]["picks"]);
}

#[tokio::test]
async fn words_follow_no_answer_but_cannot_be_added_to_an_english_card() {
    let f = Fixture::open(None).await;
    let mut filed = spending();
    let mut english = filed.clone();
    english.as_object_mut().unwrap().remove("words");
    let id = f.request(&owner(), english).await;
    let next = f.request(&owner(), filed.clone()).await;
    assert_ne!(next, id);
    filed["no_answer"] = json!("Skip the run");
    filed["words"]["no_answer"] = json!({"code":"skip_run"});
    assert_eq!(f.request(&owner(), filed.clone()).await, next);
    let requester = f
        .ok(&owner(), "consent.get", json!({"dedup_key":"daily-limit"}))
        .await;
    assert_eq!(requester["no_answer"], "Skip the run");
    assert!(requester.get("words").is_none());
    let app = get(&f, &next, json!([])).await;
    assert_eq!(result(&app)["words"], filed["words"]);
}

#[tokio::test]
async fn sign_in_words_follow_the_texts_that_refresh() {
    let f = Fixture::open(None).await;
    let filer = stamp("reserved:plexus");
    let mut filed = spending();
    filed["options"][0]["effect"] = json!("decline");
    filed["sign_in"] = json!({"label":"Add access…", "provider":"mcp", "id":"oauth:mcp:example.com-01234567",
        "resource":"https://example.com/mcp", "scopes":["mail:read"]});
    filed["words"]["sign_in"] = json!({"label":{"code":"add_access"}});
    let id = f.request(&filer, filed.clone()).await;
    filed["title"] = json!("Access expired");
    filed["words"]["title"] = json!({"code":"access_expired"});
    filed["sign_in"]["label"] = json!("Sign in again…");
    filed["words"]["sign_in"]["label"] = json!({"code":"sign_in_again"});
    assert_eq!(f.request(&filer, filed.clone()).await, id);
    let app = get(&f, &id, json!([])).await;
    assert_eq!(result(&app)["words"], filed["words"]);
}

#[tokio::test]
async fn temporary_preview_words_follow_the_visible_marker() {
    let f = Fixture::open(None).await;
    let mut filed = spending();
    filed["transient_preview"] = json!({"label":"Draft", "text":"Body"});
    filed["words"]["transient_preview"] = json!({"label":{"code":"draft"}});
    filed["words"]["preview_notes"] = json!([{"code":"preview_was_cut"}]);
    let id = f.request(&owner(), filed.clone()).await;
    let app = get(&f, &id, json!(["transient-preview"])).await;
    assert_eq!(result(&app)["transientPreview"]["label"], "Draft");
    assert_eq!(result(&app)["words"], filed["words"]);
    let requester = f
        .ok(&owner(), "consent.get", json!({"dedup_key":"daily-limit"}))
        .await;
    assert!(requester.get("transient_preview").is_none());
    assert!(requester.get("words").is_none());
}

#[tokio::test]
async fn every_recorded_card_has_exactly_the_words_for_its_visible_texts() {
    let cases = recorded().await;
    let mut cards = Vec::new();
    for (name, exchange) in &cases {
        // The module that filed the card doesn't get its words back.
        if exchange["request"]["method"] == "consent.get" && name != "picks-requester-get" {
            let card = result(exchange);
            if !permission_english::own_kind(card) {
                cards.push(card);
            }
        }
    }
    cards.extend(
        result(&cases["app-list"])["records"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| !permission_english::own_kind(c)),
    );
    assert_eq!(cards.len(), 12);
    for card in cards {
        let mut wanted = BTreeSet::new();
        let mut actual = BTreeSet::new();
        english_paths(card, &mut wanted);
        word_paths(&card["words"], "", &mut actual);
        assert_eq!(actual, wanted, "{}", card["title"]);
    }
    assert!(result(&cases["picks-requester-get"]).get("words").is_none());
}

fn word_paths(value: &Value, path: &str, paths: &mut BTreeSet<String>) {
    if value == "as_written" || value.get("code").is_some() || value.get("join").is_some() {
        paths.insert(path.to_owned());
    } else if let Some(fields) = value.as_object() {
        for (key, value) in fields {
            let path = if path.is_empty() {
                key.clone()
            } else {
                format!("{path}.{key}")
            };
            word_paths(value, &path, paths);
        }
    } else if let Some(items) = value.as_array() {
        for (index, item) in items.iter().enumerate() {
            word_paths(item, &format!("{path}[{index}]"), paths);
        }
    } else {
        panic!("not words at {path}: {value}");
    }
}

fn english_paths(card: &Value, paths: &mut BTreeSet<String>) {
    fn walk(node: &Value, path: &str, ignore: &[&str], paths: &mut BTreeSet<String>) {
        match node {
            Value::String(s) if !s.is_empty() => {
                paths.insert(path.to_owned());
            }
            Value::Object(object) => {
                for (key, value) in object.iter().filter(|(k, _)| !ignore.contains(&k.as_str())) {
                    walk(value, &format!("{path}.{key}"), ignore, paths);
                }
            }
            Value::Array(values) => {
                for (index, value) in values.iter().enumerate() {
                    walk(value, &format!("{path}[{index}]"), ignore, paths);
                }
            }
            _ => {}
        }
    }
    for (key, value) in card.as_object().unwrap() {
        let data_fields = match key.as_str() {
            "title" | "prompt" | "facts" | "warnings" | "capabilities" => &[][..],
            "target" => &["kind", "id"],
            "comparison" => &["change"],
            "explanation" | "changes" | "preview" => &["text"],
            "noAnswer" | "no_answer" => {
                walk(value, "no_answer", &[], paths);
                continue;
            }
            "dryRunText" | "dry_run_text" => {
                walk(value, "dry_run_text", &[], paths);
                continue;
            }
            "options" | "inputs" => {
                for item in value.as_array().unwrap() {
                    walk(
                        item,
                        &format!("{key}.{}", item["id"].as_str().unwrap()),
                        &["id", "kind", "effect", "group", "grant", "hpke"],
                        paths,
                    );
                }
                continue;
            }
            "cardPicks" | "card_picks" => {
                for section in value["sections"].as_array().unwrap() {
                    let path = format!("picks.{}", section["key"].as_str().unwrap());
                    walk(
                        section,
                        &path,
                        &[
                            "key",
                            "kind",
                            "options",
                            "reads",
                            "provider_module",
                            "providerModule",
                            "itemNoun",
                            "grant",
                        ],
                        paths,
                    );
                    walk(
                        &section["itemNoun"],
                        &format!("{path}.item_noun"),
                        &[],
                        paths,
                    );
                    for row in section["options"].as_array().unwrap() {
                        walk(
                            row,
                            &format!("{path}.rows.{}", row["id"].as_str().unwrap()),
                            &["id", "in"],
                            paths,
                        );
                    }
                }
                continue;
            }
            // These are record metadata or content an app renders from structured data.
            "words" | "package" | "source" | "subject" | "scope" | "requesterLabel"
            | "requester_label" | "requesterName" | "requester_name" | "elicitationId"
            | "elicitation_id" | "state" | "kind" | "urgency" | "default" | "onExpiry"
            | "on_expiry" | "lateExecution" | "late_execution" | "materialDamage"
            | "material_damage" | "createdAtMs" | "created_at_ms" | "expiresAtMs"
            | "expires_at_ms" | "picksDigest" | "picks_digest" | "dedupKey" | "dedup_key" => {
                continue
            }
            _ if !value.is_string() => continue,
            _ => panic!("unclassified card text: {key}"),
        };
        walk(value, key, data_fields, paths);
    }
}

/// A tool's reason is either shown with its phrase or omitted when it only repeats coverage.
#[tokio::test]
async fn code_tools_cards_omit_coverage_reasons_and_keep_the_words_of_other_reasons() {
    let filings: BTreeMap<String, Value> = serde_json::from_str(include_str!(
        "../fixtures/code-tools-folder-cards-v1/access.json"
    ))
    .unwrap();
    assert_eq!(filings.len(), 6);
    let code_tools = worker::stamp("aft", ScopeKind::Head);
    for (name, filing) in filings {
        let f = Fixture::open(None).await;
        f.handler.set_access_runtime(Arc::new(PermissionRuntime));
        let filed = exchange(&f, &code_tools, "consent.request", filing.clone()).await;
        let id = result(&filed)["elicitation_id"].as_str().unwrap();
        let read = get(&f, id, json!([])).await;
        let card = result(&read);
        let (text, words) = if filing["kind"] == "macos_permission" {
            (&filing["steps"], &filing["words"]["steps"])
        } else {
            (&filing["reason"], &filing["words"]["reason"])
        };
        assert!(words["code"].is_string(), "{name}");
        let facts = card["facts"].as_array().unwrap();
        let place = facts.iter().position(|fact| fact["label"] == "Reason");
        if matches!(
            name.as_str(),
            "read-file" | "read-tree" | "write-file" | "write-tree"
        ) {
            assert!(place.is_none(), "{name}: {card}");
            assert_eq!(card["reason"], *text, "{name}");
        } else {
            let place = place.unwrap_or_else(|| panic!("{name}: {card}"));
            assert_eq!(facts[place]["value"], *text, "{name}");
            assert_eq!(card["words"]["facts"][place]["value"], *words, "{name}");
        }
    }
}
