use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_decode::{option_signed_things, CardSignatures, ConsentRequest};
use cingulate_grant::{Decision, Holder, Subject, SubjectKind};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};

#[allow(dead_code)]
#[path = "../../cingulate-vectors/tests/support/option_grant_input.rs"]
mod input;
use input::{agent, email_card, grant_id, holder, install_card, row, section, Permission, PACKAGE};

const NOW: i64 = 1_000;

fn permission(id: u8) -> Permission {
    Permission::new(id, "plexus", NOW)
}

fn refusal(body: Value) -> String {
    let refusal = ConsentRequest::decode(body).unwrap_err();
    assert_eq!(refusal.code, "elicitation_invalid_request", "{refusal}");
    refusal.message
}

fn both(option: Value, sections: Vec<Value>) -> Value {
    let mut card = install_card(sections);
    card["options"][0]["local_label"] = json!("Install on this computer");
    card["options"][0]["grant"] = option;
    card
}

fn set(mut card: Value, pointer: &str, value: Value) -> Value {
    let (parent, member) = pointer.rsplit_once('/').unwrap();
    let parent = card.pointer_mut(parent).unwrap();
    match parent {
        Value::Array(items) => items[member.parse::<usize>().unwrap()] = value,
        parent => parent[member] = value,
    }
    card
}

#[test]
fn an_option_and_sections_give_their_permissions_in_signing_order() {
    let mut chat = section("chat", 3, "plexus", NOW);
    chat["grant"]["records"] = json!([
        {"grant_id": grant_id(4), "holders": {"marble": holder("marble")}},
        {"grant_id": grant_id(3), "holders": {"cedar": holder("cedar")}},
    ]);
    let card = both(
        permission(1).filed(),
        vec![section("gmail", 2, "plexus", NOW), chat],
    );
    let card = ConsentRequest::decode(card).unwrap();
    let taken = |choice: &str, selections: Value| -> Vec<(String, Option<String>)> {
        card.taken_option_grants(choice, Some(&selections))
            .unwrap()
            .into_iter()
            .map(|grant| (grant.grant_id, grant.section))
            .collect()
    };
    let (gmail, chat) = (Some("gmail".to_owned()), Some("chat".to_owned()));
    assert_eq!(
        taken(
            "install",
            json!({"chat": ["cedar", "marble"], "gmail": ["birch"]})
        ),
        [
            (grant_id(1), None),
            (grant_id(2), gmail),
            (grant_id(4), chat.clone()),
            (grant_id(3), chat),
        ]
    );
    // Birch has no permission in the second section and may be ticked anyway.
    assert_eq!(
        taken("install", json!({"chat": ["birch"], "gmail": []})),
        [(grant_id(1), None)]
    );
    assert!(taken("decline", json!({"gmail": ["cedar"]})).is_empty());
    assert_eq!(card.most_signed_option_grants(), 4);
}

#[test]
fn two_options_need_two_permissions() {
    let mut card = email_card(permission(1).filed());
    let mut other = card["options"][1].clone();
    other["id"] = json!("always_again");
    card["options"].as_array_mut().unwrap().insert(2, other);
    let refusal = ConsentRequest::decode(card.clone()).unwrap_err();
    assert_eq!(
        refusal.message,
        "options[2].grant.payload_b64url.grant_id: repeats an earlier grant id"
    );
    card["options"][2]["grant"] = permission(2).filed();
    ConsentRequest::decode(card).unwrap();
}

#[test]
fn the_grant_and_the_local_label_of_an_option_are_checked() {
    let card = || email_card(permission(1).filed());
    let filed = |change: &dyn Fn(&mut Permission)| {
        let mut permission = permission(1);
        change(&mut permission);
        email_card(permission.filed())
    };
    let subject = |kind, id: &str| {
        let mut row = row(agent("cedar"), PACKAGE, "send");
        row.subject = Subject {
            kind,
            id: id.into(),
            destination: None,
        };
        row
    };
    let rows = "options[1].grant.payload_b64url.rows";
    for (name, body, expected) in [
        (
            "no local label",
            {
                let mut card = card();
                card["options"][1].as_object_mut().unwrap().remove("local_label");
                card
            },
            "options[1].local_label: required with grant".to_owned(),
        ),
        (
            "no grant",
            {
                let mut card = card();
                card["options"][1].as_object_mut().unwrap().remove("grant");
                card
            },
            "options[1].grant: required with local_label".into(),
        ),
        (
            "blank local label",
            set(card(), "/options/1/local_label", json!("  ")),
            "options[1].local_label: must be 1-200 characters, without control characters".into(),
        ),
        (
            "long local label",
            set(card(), "/options/1/local_label", json!("ö".repeat(201))),
            "options[1].local_label: must be 1-200 characters, without control characters".into(),
        ),
        (
            "unknown member",
            set(card(), "/options/1/grant/extra", json!(1)),
            "options[1].grant.extra: unknown member".into(),
        ),
        (
            "another effect",
            set(card(), "/options/1/effect", json!("later")),
            "options[1].grant: requires effect grant".into(),
        ),
        (
            "other kind",
            set(card(), "/kind", json!("package")),
            "options[1].grant: requires consent kind".into(),
        ),
        (
            "sign in",
            {
                let mut card = card();
                card["sign_in"] = json!({"label": "Sign in", "plugin": "gmail"});
                card
            },
            "sign_in requires every options[].effect to be decline".into(),
        ),
        (
            "not canonical",
            {
                let card = card();
                let record = card["options"][1]["grant"]["record_b64url"].as_str().unwrap();
                let mut bytes = URL_SAFE_NO_PAD.decode(record).unwrap();
                bytes.push(b' ');
                set(
                    card,
                    "/options/1/grant/record_b64url",
                    json!(URL_SAFE_NO_PAD.encode(bytes)),
                )
            },
            "options[1].grant.record_b64url: record_not_canonical".into(),
        ),
        (
            "another payload",
            {
                let other = filed(&|p| p.expires_at_ms = Some(NOW + 1));
                let payload = other["options"][1]["grant"]["payload_b64url"].clone();
                set(card(), "/options/1/grant/payload_b64url", payload)
            },
            "options[1].grant.payload_b64url.payload_digest: payload_digest_mismatch".into(),
        ),
        (
            "decision",
            filed(&|p| p.decision = Decision::KeepExisting),
            "options[1].grant.payload_b64url.decision: must be use".into(),
        ),
        (
            "17 rows",
            filed(&|p| {
                p.rows = (0..17)
                    .map(|n| row(agent("cedar"), &format!("plugin-{n}"), "send"))
                    .collect()
            }),
            format!("{rows}: must hold 1 to 16 rows"),
        ),
        (
            "two holders",
            filed(&|p| p.rows.push(row(agent("marble"), PACKAGE, "send"))),
            format!("{rows}[1].holder: must equal the holder of the first row"),
        ),
        (
            "a bot",
            filed(&|p| p.rows = vec![subject(SubjectKind::Bot, "github_app:20418")]),
            format!("{rows}[0].subject.kind: has a card of its own and can't stand on this one"),
        ),
        (
            "a saved key",
            filed(&|p| p.rows = vec![subject(SubjectKind::Credential, "credential:key")]),
            format!("{rows}[0].subject.kind: has a card of its own and can't stand on this one"),
        ),
        (
            "a package as holder",
            filed(&|p| {
                p.rows[0].holder = Holder::Package {
                    name: "notes".into(),
                }
            }),
            format!("{rows}[0].holder.kind: has a card of its own and can't stand on this one"),
        ),
        (
            "name of nothing",
            set(card(), "/options/1/grant/subject_names", json!({"other": "Gmail"})),
            "options[1].grant.subject_names.other: names no bot, saved key or other subject of this card"
                .into(),
        ),
        (
            "names in another shape",
            set(card(), "/options/1/grant/subject_names", json!(["Gmail"])),
            "options[1].grant.subject_names: expected a map of names by subject id".into(),
        ),
    ] {
        assert_eq!(refusal(body), expected, "{name}");
    }
    let sixteen = filed(&|p| {
        p.rows = (0..16)
            .map(|n| row(agent("cedar"), &format!("plugin-{n:02}"), "send"))
            .collect()
    });
    ConsentRequest::decode(sixteen).unwrap();
    let project = filed(&|p| {
        p.rows[0].holder = Holder::Project {
            project_root: "/work/notes".into(),
        }
    });
    ConsentRequest::decode(project).unwrap();
}

/// A payload for a secret has members that the helpers here don't write, so this one
/// comes from the recorded samples.
#[test]
fn a_secret_has_a_card_of_its_own() {
    let set: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/grant-card-secrets-v1/cases.json"
    ))
    .unwrap();
    fn find(value: &Value) -> Option<Value> {
        match value {
            Value::Object(members)
                if members.contains_key("record_b64url")
                    && members.contains_key("payload_b64url") =>
            {
                let payload = members["payload_b64url"].as_str()?;
                let payload = String::from_utf8(URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
                (payload.contains(r#""decision":"use""#) && payload.contains(r#""kind":"secret""#))
                    .then(|| {
                        json!({"record_b64url": members["record_b64url"],
                            "payload_b64url": members["payload_b64url"]})
                    })
            }
            Value::Object(members) => members.values().find_map(find),
            Value::Array(items) => items.iter().find_map(find),
            _ => None,
        }
    }
    let message = refusal(email_card(find(&set).expect("a secret permission")));
    assert!(
        message.starts_with("options[1].grant.payload_b64url.rows[0].")
            && message.ends_with("has a card of its own and can't stand on this one"),
        "{message}"
    );
}

#[test]
fn once_and_a_permission_exclude_each_other() {
    let mut card = email_card(permission(1).filed());
    card["transient_preview"] = json!({"label": "Email", "text": "Hello", "complete": true});
    ConsentRequest::decode(card.clone()).unwrap();
    card["options"][1]["once"] = json!(true);
    assert_eq!(
        refusal(card),
        "options[1].grant: not allowed together with once"
    );
}

#[test]
fn at_most_three_options_have_a_permission() {
    let with = |count: u8| {
        let mut card = email_card(permission(1).filed());
        for n in 2..=count {
            let mut option = card["options"][1].clone();
            option["id"] = json!(format!("always_{n}"));
            option["grant"] = permission(n).filed();
            card["options"].as_array_mut().unwrap().push(option);
        }
        card
    };
    ConsentRequest::decode(with(3)).unwrap();
    assert_eq!(
        refusal(with(4)),
        "options[5].grant: at most 3 options of a card can have one"
    );
}

#[test]
fn a_section_is_checked_with_all_its_options_ticked() {
    let card = || install_card(vec![section("gmail", 1, "plexus", NOW)]);
    let grant = "card_picks.sections[0].grant";
    let at = |member: &str| format!("/card_picks/sections/0/grant/{member}");
    for (name, body, expected) in [
        (
            "unknown member",
            set(card(), &at("extra"), json!(1)),
            "extra: invalid_field",
        ),
        (
            "a bot",
            set(
                card(),
                &at("access/0/subject"),
                json!({"kind": "bot", "id": "github_app:1"}),
            ),
            "access[0].subject.kind: invalid_field",
        ),
        (
            "a secret",
            set(
                card(),
                &at("access/0/subject"),
                json!({"kind": "secret", "id": "token"}),
            ),
            "access[0].subject.kind: invalid_field",
        ),
        (
            "an automation",
            set(
                card(),
                &at("records/0/holders/marble/holder"),
                json!({"kind": "flow"}),
            ),
            "records[0].holders.marble.holder.kind: invalid_field",
        ),
        (
            "the same Fonso twice",
            set(
                card(),
                &at("records/0/holders/marble/holder"),
                holder("cedar")["holder"].clone(),
            ),
            "records[0].holders.marble.holder: repeated",
        ),
        (
            "an option that isn't there",
            set(card(), &at("records/0/holders/oak"), holder("oak")),
            "records[0].holders.oak: names no option of this section",
        ),
        (
            "an option in two records",
            {
                let mut card = card();
                let records = card.pointer_mut(&at("records")).unwrap();
                records
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"grant_id": grant_id(2), "holders": {"cedar": holder("cedar")}}));
                card
            },
            "records[1].holders.cedar: repeated",
        ),
        (
            "ended before it is issued",
            set(card(), &at("expires_at_ms"), json!(NOW)),
            "expires_at_ms: invalid_field",
        ),
        (
            "17 replaced permissions",
            {
                let ids = |from: u8, to: u8| json!((from..to).map(grant_id).collect::<Vec<_>>());
                let card = set(
                    card(),
                    &at("records/0/holders/cedar/replaces"),
                    ids(100, 109),
                );
                set(
                    card,
                    &at("records/0/holders/marble/replaces"),
                    ids(109, 117),
                )
            },
            "records[0].holders: limit_exceeded",
        ),
        (
            "name of nothing",
            set(card(), &at("subject_names"), json!({"other": "Gmail"})),
            "subject_names.other: names no bot, saved key or other subject of this card",
        ),
    ] {
        assert_eq!(refusal(body), format!("{grant}.{expected}"), "{name}");
    }
    assert_eq!(
        refusal(install_card(vec![
            section("gmail", 1, "plexus", NOW),
            section("chat", 1, "plexus", NOW),
        ])),
        "card_picks.sections[1].grant.records[0].grant_id: repeats an earlier grant id"
    );
    let mut signed_in = card();
    signed_in["sign_in"] = json!({"label": "Sign in", "plugin": "gmail"});
    assert_eq!(
        refusal(signed_in),
        "sign_in cannot be combined with card_picks"
    );
    let mut everywhere = card();
    everywhere["applies_to"] = json!("every_computer");
    ConsentRequest::decode(everywhere).unwrap();
}

#[test]
fn one_answer_can_sign_at_most_64_permissions() {
    let card = |records: u8, option: bool| {
        let mut section = section("gmail", 1, "plexus", NOW);
        section["max"] = json!(records);
        section["options"] = (0..records)
            .map(|n| json!({"id": format!("o{n}"), "label": "Fonso"}))
            .collect();
        section["grant"]["records"] = (0..records)
            .map(|n| {
                json!({"grant_id": grant_id(n + 1),
                    "holders": {format!("o{n}"): holder(&n.to_string())}})
            })
            .collect();
        if option {
            both(permission(200).filed(), vec![section])
        } else {
            install_card(vec![section])
        }
    };
    ConsentRequest::decode(card(64, false)).unwrap();
    ConsentRequest::decode(card(63, true)).unwrap();
    assert_eq!(
        refusal(card(64, true)),
        "card_picks.sections[0].grant.records: one answer could sign more than 64 permissions"
    );
}

/// The card can be filed anew while an app's signature is on its way or being checked.
#[test]
fn a_signed_list_gives_no_containers_for_other_permissions() {
    let taken = |ids: [u8; 2]| {
        let sections = vec![
            section("gmail", ids[0], "plexus", NOW),
            section("chat", ids[1], "plexus", NOW),
        ];
        ConsentRequest::decode(install_card(sections))
            .unwrap()
            .taken_option_grants(
                "install",
                Some(&json!({"gmail": ["cedar"], "chat": ["cedar"]})),
            )
            .unwrap()
    };
    let signed = taken([1, 2]);
    let signed = option_signed_things(&signed);
    let mut digests: Vec<_> = signed
        .records
        .iter()
        .map(|(_, entry)| {
            let record = URL_SAFE_NO_PAD.decode(&entry.record_b64url).unwrap();
            format!("{:x}", Sha256::digest(record))
        })
        .collect();
    digests.sort();
    let answer = json!({"grantListSignature": {
        "signer": "ab".repeat(32),
        "digests": digests,
        "signature_b64url": URL_SAFE_NO_PAD.encode([0x30, 6, 2, 1, 1, 2, 1, 1]),
    }});
    let signatures = CardSignatures::parse(&answer, &signed).unwrap();
    assert_eq!(signatures.containers(&signed).unwrap().len(), 2);
    let refused = signatures
        .containers(&option_signed_things(&taken([1, 3])))
        .unwrap_err();
    assert_eq!(refused.code, "elicitation_invalid_answer");
}

#[test]
fn only_the_named_modules_may_issue() {
    let grants = |body| {
        ConsentRequest::decode(body)
            .unwrap()
            .option_grants()
            .unwrap()
    };
    let mut other_record = permission(1);
    other_record.record_issuer = "claustrum";
    let mut other_payload = permission(1);
    other_payload.payload_issuer = "claustrum";
    for (body, member) in [
        (
            email_card(other_record.filed()),
            Some("options[1].grant.record_b64url.issuer: "),
        ),
        (
            email_card(other_payload.filed()),
            Some("options[1].grant.payload_b64url.issuer: "),
        ),
        (
            install_card(vec![section("gmail", 1, "claustrum", NOW)]),
            Some("card_picks.sections[0].grant.issuer: "),
        ),
        (email_card(permission(1).filed()), None),
    ] {
        let checked = grants(body)[0].check_issuer(|issuer| issuer == "plexus");
        match member {
            Some(member) => {
                let refusal = checked.unwrap_err();
                assert!(refusal.message.starts_with(member), "{refusal}");
            }
            None => checked.unwrap(),
        }
    }
}

#[test]
fn the_earliest_delivery_deadline_bounds_the_card() {
    let mut late = section("gmail", 2, "plexus", NOW);
    late["grant"]["deliver_until_ms"] = json!(9_000);
    let mut option = permission(1);
    option.deliver_until_ms = 10_000;
    let card = ConsentRequest::decode(both(option.filed(), vec![late])).unwrap();
    assert_eq!(card.option_grants_delivery(NOW, None).unwrap(), Some(9_000));
    assert_eq!(
        card.option_grants_delivery(NOW, Some(8_000)).unwrap(),
        Some(9_000)
    );
    let message = |now, ttl| card.option_grants_delivery(now, ttl).unwrap_err().message;
    assert_eq!(
        message(NOW, Some(8_001)),
        "expires_in_ms: card expiry exceeds card_picks.sections[0].grant.deliver_until_ms"
    );
    assert_eq!(
        message(9_000, None),
        "card_picks.sections[0].grant.deliver_until_ms: has passed"
    );
    let mut long = permission(1);
    long.deliver_until_ms = NOW + 7 * 86_400_000 + 1;
    let long = ConsentRequest::decode(email_card(long.filed())).unwrap();
    assert_eq!(
        long.option_grants_delivery(NOW, None).unwrap_err().message,
        "options[1].grant.record_b64url.deliver_until_ms: is more than 7 days after issued_at_ms"
    );
}

#[test]
fn filing_again_differs_only_in_what_a_record_allows() {
    let compared = |body| {
        ConsentRequest::decode(body)
            .unwrap()
            .comparable_option_grants()
    };
    let card = |id: u8, now: i64| {
        both(
            Permission::new(id, "plexus", now).filed(),
            vec![section("gmail", id + 1, "plexus", now)],
        )
    };
    let first = compared(card(1, NOW));
    assert_eq!(first, compared(card(3, NOW + 5)));
    let mut named = card(3, NOW + 5);
    named["options"][0]["grant"]["subject_names"] = json!({PACKAGE: "Gmail"});
    named["card_picks"]["sections"][0]["grant"]["subject_names"] = json!({PACKAGE: "Gmail"});
    assert_eq!(first, compared(named));
    let grant = "/card_picks/sections/0/grant";
    let mut replacing = Permission::new(3, "plexus", NOW + 5);
    replacing.replaces = vec![grant_id(9)];
    for changed in [
        set(
            card(3, NOW + 5),
            &format!("{grant}/records/0/holders/cedar/replaces"),
            json!([grant_id(9)]),
        ),
        set(
            card(3, NOW + 5),
            &format!("{grant}/expires_at_ms"),
            json!(NOW + 10_000),
        ),
        both(
            replacing.filed(),
            vec![section("gmail", 4, "plexus", NOW + 5)],
        ),
    ] {
        assert_ne!(first, compared(changed));
    }
}
