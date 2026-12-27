use std::collections::{BTreeMap, BTreeSet};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use cingulate_grant::{
    deny_words, render_deny, resource_label, DenyAction, DenyComputers, DenyHolder, DenyInput,
    DenyPayload, DenyRecordFacts, DenyRowInput, DenySubject, Name, Names, Resource, ResourceKind,
    SubjectKind, CAUSES_JSON,
};
use cortexkit_causes::{CauseList, Phrase, Text, ValueType};
use cortexkit_fleet_records::{verify, Context, DeviceKey, KeyBook, Kind, Record};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

fn string(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn take(values: &mut Map<String, Value>, key: &str) -> String {
    string(
        &values
            .remove(key)
            .unwrap_or_else(|| panic!("missing {key}")),
    )
    .to_owned()
}

fn recipient(values: &mut Map<String, Value>) -> String {
    match take(values, "to").as_str() {
        "address" => take(values, "address"),
        "domain" => format!("anyone at {}", take(values, "domain")),
        "anyone" => "anyone".into(),
        other => panic!("unexpected recipient choice {other}"),
    }
}

fn website(values: &mut Map<String, Value>) -> String {
    match take(values, "site").as_str() {
        "host" => take(values, "host"),
        "domain" => format!("{} and everything below it", take(values, "domain")),
        "public" => "any public website".into(),
        other => panic!("unexpected website choice {other}"),
    }
}

// Render only the on-the-wire phrase. No payload, name table or card goes in.
fn english(phrase: &Phrase) -> String {
    assert_eq!(phrase.module.as_deref(), Some("cingulate-grant"));
    let mut values = serde_json::to_value(&phrase.values)
        .unwrap()
        .as_object()
        .unwrap()
        .clone();
    let who = match take(&mut values, "holder").as_str() {
        "every_fonso" => "No Fonso may".into(),
        "project" => format!("No Fonso in {} may", take(&mut values, "project")),
        "fonso" => {
            let fonso = values.remove("fonso").unwrap();
            assert!(!string(&fonso["id"]).is_empty());
            format!("{} may not", string(&fonso["name"]))
        }
        other => panic!("unexpected holder choice {other}"),
    };
    let with = |values: &mut Map<String, Value>| {
        values
            .remove("subject")
            .map_or_else(String::new, |subject| format!(" with {}", string(&subject)))
    };
    let body = match phrase.code.as_str() {
        "may_not_use" => format!("use {}", take(&mut values, "subject")),
        "may_not_use_on" => format!(
            "use {} on {}",
            take(&mut values, "subject"),
            take(&mut values, "resource")
        ),
        "may_not_email" => format!("email {}{}", recipient(&mut values), with(&mut values)),
        "may_not_open" => format!("open {}{}", website(&mut values), with(&mut values)),
        "may_not_do" => format!("{}{}", take(&mut values, "what"), with(&mut values)),
        "may_not_do_on" => format!(
            "{}{} on {}",
            take(&mut values, "what"),
            with(&mut values),
            take(&mut values, "resource")
        ),
        "may_not_do_to" => format!(
            "{}{} to {}",
            take(&mut values, "what"),
            with(&mut values),
            recipient(&mut values)
        ),
        "may_not_do_at" => format!(
            "{}{} on {}",
            take(&mut values, "what"),
            with(&mut values),
            website(&mut values)
        ),
        other => panic!("unexpected phrase code {other}"),
    };
    assert!(values.is_empty(), "unused values: {values:?}");
    format!("{who} {body}.")
}

fn check_rows(payload: &DenyPayload, names: &Names, list: &CauseList) {
    let words = deny_words(payload, names);
    let card = render_deny(payload, names);
    assert_eq!(words.len(), card.rows.len());
    for ((words, card), row) in words.into_iter().zip(card.rows).zip(payload.rows()) {
        // All names and targets in these inputs fit their form. A recorded
        // multi-action row may also be shortened, but it always needs English.
        if row.actions().is_some_and(|actions| actions.len() > 1) {
            assert!(words.is_none(), "several actions: {}", card.line);
            continue;
        }
        let phrase = words.unwrap_or_else(|| panic!("unexpected English fallback: {}", card.line));
        if let DenyHolder::Agent { agent_id } = row.holder() {
            let serialized = serde_json::to_value(&phrase.values).unwrap();
            assert_eq!(string(&serialized["fonso"]["id"]), agent_id);
        }
        Text::Phrase(phrase.clone()).check().unwrap();
        list.allows_phrase(&phrase).unwrap();
        assert_eq!(english(&phrase), card.line, "{}", row.row_key());
    }
}

fn recorded_payload(case: &Value) -> DenyPayload {
    let record = &case["record"];
    let computers = if record["computers"] == "fleet" {
        DenyComputers::Fleet
    } else {
        DenyComputers::Listed(serde_json::from_value(record["computers"].clone()).unwrap())
    };
    DenyPayload::decode(
        string(&case["payload_utf8"]).as_bytes(),
        DenyRecordFacts {
            id: string(&record["id"]),
            issuer: string(&record["issuer"]),
            computers: &computers,
            payload_digest: string(&record["payload_digest"]),
        },
    )
    .unwrap()
}

#[test]
fn recorded_refusals_match_their_unchanged_english() {
    let list = CauseList::parse(CAUSES_JSON).unwrap();
    let valid: Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/deny-payload-v1/valid.json"
    ))
    .unwrap();
    for case in valid["cases"].as_array().unwrap() {
        let payload = recorded_payload(case);
        for render in case["renders"].as_array().unwrap() {
            let names = serde_json::from_value(render["names"].clone()).unwrap();
            let card = render_deny(&payload, &names);
            assert_eq!(
                serde_jcs::to_string(&card).unwrap(),
                string(&render["card_jcs"]),
                "{}",
                case["case"]
            );
            check_rows(&payload, &names, &list);
        }
    }
    let covers: Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/deny-payload-v1/covers.json"
    ))
    .unwrap();
    for case in covers["cases"].as_array().unwrap() {
        // The coverage fixtures give rows without an envelope; their README
        // permits any ID, issuer and computers when making the payload.
        let fixture = json!({
            "kind": "deny-payload/v1", "deny_id": "d0".repeat(16), "issuer": "example-guard",
            "computers": "fleet", "rows": case["rows"],
        });
        let bytes = serde_jcs::to_vec(&fixture).unwrap();
        let payload = DenyPayload::decode(
            &bytes,
            DenyRecordFacts {
                id: string(&fixture["deny_id"]),
                issuer: string(&fixture["issuer"]),
                computers: &DenyComputers::Fleet,
                payload_digest: &format!("{:x}", Sha256::digest(&bytes)),
            },
        )
        .unwrap();
        check_rows(&payload, &Names::default(), &list);
    }
}

const CEDAR: &str = "agent-cedar";
const GARDEN: &str = "/work/garden";
const PLUGIN: (SubjectKind, &str) = (SubjectKind::Package, "example-plugin");
const BOT: (SubjectKind, &str) = (SubjectKind::Bot, "github_app:42");
const BROWSER: (SubjectKind, &str) = (SubjectKind::Ability, "browser");

fn encode(
    holder: DenyHolder,
    (kind, id): (SubjectKind, &str),
    resource: Option<Resource>,
    actions: Option<Vec<DenyAction>>,
) -> DenyPayload {
    DenyPayload::encode(DenyInput {
        deny_id: "d0".repeat(16),
        issuer: "example-guard".into(),
        computers: DenyComputers::Fleet,
        rows: vec![DenyRowInput {
            holder,
            subject: DenySubject {
                kind,
                id: id.into(),
            },
            resource,
            actions,
        }],
    })
    .unwrap()
}

fn named(id: &str, name: &str) -> (String, Name) {
    (
        id.into(),
        Name {
            name: name.into(),
            source: "catalog".into(),
        },
    )
}

fn action(id: &str, label: &str) -> DenyAction {
    DenyAction {
        id: id.into(),
        label: label.into(),
    }
}

#[test]
fn every_holder_action_place_and_subject_combination_matches_with_or_without_names() {
    use ResourceKind::{Email, Repository, Website};

    let names = Names {
        agents: [named(CEDAR, "Cedar")].into(),
        projects: [named(GARDEN, "garden")].into(),
        // Even a catalog entry cannot change the built-in browser's fixed name.
        subjects: [
            named(PLUGIN.1, "Example Plugin"),
            named(BOT.1, "Example bot"),
            named(BROWSER.1, "Not the browser name"),
        ]
        .into(),
        ..Names::default()
    };
    let list = CauseList::parse(CAUSES_JSON).unwrap();
    let places = [
        None,
        Some((Email, "exact:anna@example.com")),
        Some((Email, "domain:example.com")),
        Some((Email, "anyone")),
        Some((Website, "site:https://www.example.org")),
        Some((Website, "site:http://www.example.org:8080")),
        Some((Website, "domain:example.com")),
        Some((Website, "public")),
        Some((Repository, "github:example-org/demo")),
    ];
    for holder in [
        DenyHolder::EveryAgent,
        DenyHolder::Project {
            project_root: GARDEN.into(),
        },
        DenyHolder::Agent {
            agent_id: CEDAR.into(),
        },
    ] {
        for actions in [None, Some(vec![action("write", "Écrire")])] {
            for place in places {
                for subject in [PLUGIN, BOT, BROWSER] {
                    let resource = place.map(|(kind, key)| Resource {
                        kind,
                        key: key.into(),
                        label: resource_label(kind, key)
                            .unwrap_or_else(|| "example-org/demo".into()),
                    });
                    let payload = encode(holder.clone(), subject, resource, actions.clone());
                    for names in [&names, &Names::default()] {
                        check_rows(&payload, names, &list);
                    }
                }
            }
        }
    }
}

#[test]
fn shortened_english_falls_back_even_when_each_value_fits() {
    let holder = DenyHolder::Agent {
        agent_id: CEDAR.into(),
    };
    let names = Names {
        agents: [named(CEDAR, &"C".repeat(200))].into(),
        subjects: [named(PLUGIN.1, &"P".repeat(200))].into(),
        ..Names::default()
    };
    let payload = encode(holder, PLUGIN, None, None);
    let line = &render_deny(&payload, &names).rows[0].line;
    assert!(line.contains('…'), "the English must have been shortened");
    assert_eq!(deny_words(&payload, &names), [None]);
}

#[test]
fn a_sentence_that_just_fits_keeps_the_phrase() {
    let payload = encode(DenyHolder::EveryAgent, PLUGIN, None, None);
    let names = Names {
        subjects: [named(PLUGIN.1, &format!("{}…", "P".repeat(381)))].into(),
        ..Names::default()
    };
    let line = &render_deny(&payload, &names).rows[0].line;
    assert_eq!(line.chars().count(), 400);
    check_rows(&payload, &names, &CauseList::parse(CAUSES_JSON).unwrap());
}

#[test]
fn several_actions_use_the_english_even_when_the_sentence_fits() {
    let payload = encode(
        DenyHolder::EveryAgent,
        PLUGIN,
        None,
        Some(vec![action("read", "Read"), action("write", "Write")]),
    );
    assert_eq!(
        render_deny(&payload, &Names::default()).rows[0].line,
        "No Fonso may read or write with example-plugin."
    );
    assert_eq!(deny_words(&payload, &Names::default()), [None]);
}

#[test]
fn a_name_that_the_english_changes_has_no_phrase() {
    let payload = encode(DenyHolder::EveryAgent, PLUGIN, None, None);
    let named = |name: &str| Names {
        subjects: [named(PLUGIN.1, name)].into(),
        ..Names::default()
    };
    for name in ["Example\u{202e}Plugin", "Example\nPlugin"] {
        let line = &render_deny(&payload, &named(name)).rows[0].line;
        assert!(!line.contains(name), "{line:?}");
        assert_eq!(deny_words(&payload, &named(name)), [None], "{name:?}");
    }
    // The joiner inside an emoji is an invisible character, too, but the English
    // keeps it.
    let list = CauseList::parse(CAUSES_JSON).unwrap();
    check_rows(&payload, &named("Rockets 👩\u{200d}🚀"), &list);
}

#[test]
fn values_that_do_not_fit_their_form_use_the_english() {
    let payload = encode(DenyHolder::EveryAgent, PLUGIN, None, None);
    let too_long = "P".repeat(401);
    for name in [too_long.as_str(), ""] {
        let names = Names {
            subjects: [named(PLUGIN.1, name)].into(),
            ..Names::default()
        };
        assert_eq!(
            deny_words(&payload, &names),
            [None],
            "name of length {}",
            name.len()
        );
    }
}

struct TestComputer<'a> {
    id: &'a str,
    key: [u8; 32],
}

impl KeyBook for TestComputer<'_> {
    fn device(&self, _: &str) -> Option<DeviceKey> {
        None
    }

    fn computer(&self, id: &str) -> Vec<[u8; 32]> {
        if id == self.id {
            vec![self.key]
        } else {
            Vec::new()
        }
    }
}

#[test]
fn signed_reader_samples_cover_each_code_and_choice() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/deny-words-v1/vectors.json"
    ))
    .unwrap();
    assert_eq!(vectors["kind"], "deny-words-v1");
    let names = serde_json::from_value(vectors["names"].clone()).unwrap();
    let list = CauseList::parse(CAUSES_JSON).unwrap();
    let computer = TestComputer {
        id: string(&vectors["computer"]),
        key: STANDARD
            .decode(string(&vectors["public_key"]))
            .unwrap()
            .try_into()
            .unwrap(),
    };
    let context = Context {
        expected_kinds: &[Kind::Deny],
        fleet_id: string(&vectors["fleet"]),
        machine_id: computer.id,
        now_ms: vectors["now_ms"].as_u64().unwrap(),
        keys: &computer,
        first_apply: true,
    };
    let mut choices = BTreeMap::<(String, String), BTreeSet<String>>::new();
    for case in vectors["cases"].as_array().unwrap() {
        let label = string(&case["case"]);
        let verified = verify(string(&case["signed_utf8"]).as_bytes(), &context)
            .unwrap_or_else(|err| panic!("{label}: {err:?}"));
        let Record::Deny(record) = verified.record else {
            panic!("{label}: not a denial")
        };
        assert_eq!(record.computers, cortexkit_fleet_records::Computers::Fleet);
        let bytes = verified.payload.unwrap();
        assert_eq!(bytes, string(&case["payload_utf8"]).as_bytes(), "{label}");
        let payload = DenyPayload::decode(
            &bytes,
            DenyRecordFacts {
                id: &record.id,
                issuer: &record.issuer,
                computers: &DenyComputers::Fleet,
                payload_digest: &record.payload_digest,
            },
        )
        .unwrap();
        let card = render_deny(&payload, &names);
        assert_eq!(card.rows.len(), 1, "{label}");
        assert_eq!(card.rows[0].line, string(&case["line"]), "{label}");
        let mut words = deny_words(&payload, &names);
        assert_eq!(words.len(), 1, "{label}");
        let phrase = words.pop().unwrap().unwrap();
        assert_eq!(
            serde_json::to_value(&phrase).unwrap(),
            case["phrase"],
            "{label}"
        );
        assert_eq!(english(&phrase), string(&case["line"]), "{label}");
        list.allows_phrase(&phrase).unwrap();
        for (key, value) in case["phrase"]["values"].as_object().unwrap() {
            if matches!(key.as_str(), "holder" | "site" | "to") {
                choices
                    .entry((phrase.code.clone(), key.clone()))
                    .or_default()
                    .insert(string(value).into());
            }
        }
    }
    for definition in list.phrases {
        for value in definition.values {
            if value.value_type == ValueType::Choice {
                let expected = value.options.unwrap().into_iter().collect();
                assert_eq!(
                    choices.remove(&(definition.code.clone(), value.name.clone())),
                    Some(expected),
                    "{}/{}",
                    definition.code,
                    value.name
                );
            }
        }
    }
    assert!(
        choices.is_empty(),
        "undeclared choices in samples: {choices:?}"
    );
}
