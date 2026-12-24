//! An ordinary card with signed permissions: the entry says what was allowed.
use super::*;

#[allow(dead_code)]
#[path = "../../../../cingulate-vectors/tests/support/option_grant_input.rs"]
pub(super) mod input;
use input::{email_card, install_card, section, Permission, PACKAGE};

fn sign(f: &Scratch, id: &str, choice: &str, selections: Option<&Value>) -> CardSignatures {
    let card = f.db().get_phone(id, 1001).unwrap().unwrap().request;
    let taken = card.taken_option_grants(choice, selections).unwrap();
    let signatures: Vec<_> = taken
        .iter()
        .map(|grant| {
            json!({"grant_id":grant.grant_id,"signer":"ab".repeat(32),"signature_b64url":SIGNATURE})
        })
        .collect();
    CardSignatures::parse(
        &json!({"grantSignatures":signatures}),
        &cingulate_decode::option_signed_things(&taken),
    )
    .unwrap()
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
