//! An ordinary card with signed permissions: the entry says what was allowed.
use super::*;

#[allow(dead_code)]
#[path = "../../../../cingulate-vectors/tests/support/option_grant_input.rs"]
pub(super) mod input;
use cingulate_grant::{resource_label, Resource, ResourceKind};
use input::{email_card, install_card, section, Permission, PACKAGE};

fn sign(f: &Scratch, id: &str, choice: &str, selections: Option<&Value>) -> CardSignatures {
    let card = f.db().get_phone(id, 1001).unwrap().unwrap().request;
    let taken = card.taken_option_grants(choice, selections).unwrap();
    sign_things(&cingulate_decode::option_signed_things(&taken))
}

fn phone() -> AnswerProvenance<'static> {
    AnswerProvenance {
        device: Some(PHONE),
        surface: None,
    }
}

fn always() -> Value {
    let mut grant = Permission::new(1, "plexus", 1000).filed();
    grant["subject_names"] = json!({PACKAGE: "Gmail"});
    email_card(grant)
}

#[test]
fn a_signed_choice_is_told_by_its_permission() {
    let f = Scratch::new();
    let id = f.file(always());
    let signatures = sign(&f, &id, "always_exact", None);
    let answer = CardPicksAnswer::default();
    f.db()
        .answer_signed_options(
            &id,
            "always_exact",
            phone(),
            None,
            None,
            answer,
            &signatures,
            1001,
        )
        .unwrap();
    let entry = f.entry(&id);
    completeness::assert_complete(&entry, 0);
    assert_eq!(
        entry["said"],
        json!({
            "summary": {"c": "one_permission"},
            "details": [
                {"l": {"c": "holder_fonso", "v": {"fonso": {"id": "agent-cedar"}}}, "p": [
                    {"c": "subject", "v": {"kind": "package", "subject": {"id": PACKAGE, "name": "Gmail"}}},
                    {"c": "can_send", "v": {"what": [{"id": "send:anna@example.com", "name": "Send an email"}]}},
                ]},
                {"l": {"c": "computers"}, "p": [{"c": "computers", "v": {"computers": [
                    {"id": input::STUDIO}, {"id": input::LAPTOP},
                ]}}]},
            ],
        })
    );
    assert_eq!(
        entry["choice"]["label"],
        "Always allow emails to anna@example.com"
    );
    assert_eq!(
        entry["summary"],
        "Gmail: Send an email. For {agent:agent-cedar}, on 2 computers."
    );
    assert_eq!(
        entry["details"],
        json!([
            {"label":"{agent:agent-cedar}","value":"Gmail · Can send: Send an email"},
            {"label":"Computers","value":
                "{computer:10000000000000000000000000000000}, {computer:20000000000000000000000000000000}"},
        ])
    );
}

#[test]
fn history_uses_only_subject_names_that_the_permission_card_shows() {
    let longest = "ü".repeat(64);
    for (name, shown) in [
        (longest.clone(), longest.as_str()),
        (format!("{longest}ü"), PACKAGE),
        ("Mail\u{200b}".to_owned(), PACKAGE),
    ] {
        let f = Scratch::new();
        let mut grant = Permission::new(1, "plexus", 1000).filed();
        grant["subject_names"] = json!({PACKAGE: name});
        let id = f.file(json!({"kind":"grant", "grant":grant}));
        f.answer(&id, "decline", 1001).unwrap();
        let entry = f.entry(&id);
        assert!(entry["summary"].as_str().unwrap().starts_with(shown));
        assert_eq!(
            entry["details"][0]["value"],
            format!("{shown} · Can send: Send an email")
        );
        let original = f.db().get_owned(&identity().owner, &id, 1002).unwrap();
        assert_eq!(
            original.requester_wire(None)["grant"]["subject_names"][PACKAGE],
            name
        );
    }
}

#[test]
fn each_permission_of_a_card_keeps_the_name_that_it_showed() {
    let f = Scratch::new();
    let mut section = section("gmail", 2, "plexus", 1000);
    section["grant"]["subject_names"] = json!({PACKAGE: "Google Mail"});
    let mut card = install_card(vec![section]);
    let mut grant = Permission::new(1, "plexus", 1000).filed();
    grant["subject_names"] = json!({PACKAGE: "Gmail"});
    card["options"][0]["grant"] = grant;
    card["options"][0]["local_label"] = json!("Install on this computer");
    let id = f.file(card);
    let selections = json!({"gmail":["marble"]});
    let signatures = sign(&f, &id, "install", Some(&selections));
    let digest = json!("picks-1");
    let answer = CardPicksAnswer {
        selections: Some(&selections),
        digest: Some(&digest),
        ..CardPicksAnswer::default()
    };
    f.db()
        .answer_signed_options(
            &id,
            "install",
            phone(),
            None,
            None,
            answer,
            &signatures,
            1001,
        )
        .unwrap();
    let details = f.entry(&id)["details"].clone();
    assert_eq!(details[0]["value"], "Gmail · Can send: Send an email");
    assert_eq!(details[1]["value"], "Google Mail · Can read: Read");
}

#[test]
fn an_app_reads_the_signed_label_without_loading_the_permission() {
    let f = Scratch::new();
    let id = f.file(always());
    let signatures = sign(&f, &id, "always_exact", None);
    f.db()
        .answer_signed_options(
            &id,
            "always_exact",
            phone(),
            None,
            None,
            CardPicksAnswer::default(),
            &signatures,
            1001,
        )
        .unwrap();
    let owner = f.db().get_owned_inputs("owner", &id, 1002).unwrap();
    assert_eq!(owner.option_grant_containers.unwrap().len(), 1);
    let label = f.entry(&id)["choice"]["label"].clone();
    let check = || {
        let card = f.db().get_phone(&id, 1002).unwrap().unwrap();
        assert!(card.option_grant_containers.is_none());
        assert_eq!(card.phone(None)["options"][1]["label"], label);
    };
    check();
    f.sql("UPDATE elicitation_records SET record_json=json_set(record_json,'$.request.options[1].grant.payload_b64url','unknown')");
    assert!(f.db().get_owned_inputs("owner", &id, 1002).is_err());
    check();
}

#[test]
fn a_place_has_the_word_that_fits_it() {
    let f = Scratch::new();
    let mut permission = Permission::new(1, "plexus", 1000);
    let row = permission.rows.remove(0);
    for (kind, key, label) in [
        (ResourceKind::Email, "domain:example.org", None),
        (ResourceKind::Email, "exact:anna@example.org", None),
        (ResourceKind::Website, "domain:example.com", None),
        (
            ResourceKind::Repository,
            "github:example-org/garden",
            Some("example-org/garden"),
        ),
    ] {
        let mut row = row.clone();
        let label = label
            .map(str::to_owned)
            .or_else(|| resource_label(kind, key));
        row.resource = Some(Resource {
            kind,
            key: key.into(),
            label: label.unwrap(),
        });
        permission.rows.push(row);
    }
    let mut grant = permission.filed();
    grant["subject_names"] = json!({PACKAGE: "Gmail"});
    let id = f.file(email_card(grant));
    let signatures = sign(&f, &id, "always_exact", None);
    let answer = CardPicksAnswer::default();
    f.db()
        .answer_signed_options(
            &id,
            "always_exact",
            phone(),
            None,
            None,
            answer,
            &signatures,
            1001,
        )
        .unwrap();
    let entry = f.entry(&id);
    completeness::assert_complete(&entry, 0);
    let email = entry["said"]["details"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["p"][0]["v"]["resource"]["id"] == "exact:anna@example.org")
        .unwrap();
    assert_eq!(
        email["p"][0],
        json!({"c":"subject","v":{
            "kind":"package","subject":{"id":PACKAGE,"name":"Gmail"},
            "resource":{"kind":"email","id":"exact:anna@example.org","name":"anna@example.org"},"place":"to",
        }})
    );
    let mut places: Vec<_> = (entry["details"].as_array().unwrap().iter())
        .filter_map(|row| row["value"].as_str().unwrap().split_once(" · "))
        .map(|(place, _)| place)
        .collect();
    places.sort_unstable();
    assert_eq!(
        places,
        [
            "Gmail in example-org/garden",
            "Gmail on example.com and everything below it",
            "Gmail to anna@example.org",
            "Gmail to anyone at example.org",
        ]
    );
}

#[test]
fn the_same_choice_without_a_signature_counts_on_this_computer() {
    let f = Scratch::new();
    let id = f.file(always());
    f.answer(&id, "always_exact", 1001).unwrap();
    let entry = f.entry(&id);
    assert_eq!(
        entry["choice"]["label"],
        "Always allow emails to anna@example.com on this computer"
    );
    assert_eq!(entry["summary"], "Send an email");
    assert_eq!(entry.get("details"), None);
}

#[test]
fn signed_ticks_are_told_with_the_ones_that_were_taken() {
    let f = Scratch::new();
    let mut chat = section("chat", 2, "plexus", 1000);
    chat["grant"]["computers"] = json!([input::STUDIO]);
    let id = f.file(install_card(vec![
        section("gmail", 1, "plexus", 1000),
        chat,
    ]));
    let selections = json!({"gmail":["marble"],"chat":["cedar"]});
    let signatures = sign(&f, &id, "install", Some(&selections));
    let digest = json!("picks-1");
    let answer = CardPicksAnswer {
        selections: Some(&selections),
        digest: Some(&digest),
        ..CardPicksAnswer::default()
    };
    f.db()
        .answer_signed_options(
            &id,
            "install",
            phone(),
            None,
            None,
            answer,
            &signatures,
            1001,
        )
        .unwrap();
    let entry = f.entry(&id);
    assert_eq!(
        entry["summary"],
        "2 permissions for 2 Fonsos, on 2 computers."
    );
    assert_eq!(entry["picked"], json!(["Marble", "Cedar"]));
    // The chosen option has just one label. Even a signed selection in a
    // section must not cause an outbox lookup for an app.
    f.sql("DROP TABLE grant_card_outbox");
    assert!(f.db().get_phone(&id, 1002).unwrap().is_some());
    let studio = "{computer:10000000000000000000000000000000}";
    assert_eq!(
        entry["details"],
        json!([
            {"label":"{agent:agent-marble}","value":"@example/plugin-gmail · Can read: Read"},
            {"label":"Computers","value":
                format!("{studio}, {{computer:20000000000000000000000000000000}}")},
            {"label":"{agent:agent-cedar}","value":"@example/plugin-chat · Can read: Read"},
            {"label":"Computers","value":studio},
        ])
    );
}

/// Without a `dedup_key` a repeated filing is known by its permission.
#[test]
fn a_repeated_permission_updates_the_catalog_name() {
    let f = Scratch::new();
    let mut card = always();
    let id = f.file(card.clone());
    for name in ["@example/plugin-gmail", "@example/plugin-mail"] {
        card["target"]["id"] = json!(name);
        assert_eq!(f.file(card.clone()), id);
        let open = f.db().get_phone(&id, 1001).unwrap().unwrap();
        assert_eq!(open.request.target.id.as_deref(), Some(name));
    }
}
