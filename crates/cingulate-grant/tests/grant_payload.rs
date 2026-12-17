use std::collections::BTreeSet;

use cingulate_grant::{
    render, Action, Decision, Effect, GrantFacts, GrantInput, GrantPayload, Group, Holder, Name,
    Names, PayloadKind, RecordFacts, Resource, ResourceKind, RowFacts, RowInput, Subject,
    SubjectKind,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const GRANT_ID: &str = "00112233445566778899aabbccddeeff";
const COMPUTER_A: &str = "123456789012345678901234567890aa";
const COMPUTER_B: &str = "123456789012345678901234567890ab";
const COMPUTER_C: &str = "abcd1234000000000000000000000000";

fn input() -> GrantInput {
    GrantInput {
        grant_id: GRANT_ID.into(),
        issuer: "example-guard".into(),
        decision: Decision::Use,
        rows: vec![RowInput {
            holder: Holder::Agent {
                agent_id: "agent|a%".into(),
            },
            subject: Subject {
                kind: SubjectKind::Connection,
                destination: None,
                id: "mail|a".into(),
            },
            resource: Some(Resource {
                kind: ResourceKind::MailDomain,
                key: "*".into(),
                label: "Example mail".into(),
            }),
            actions: vec![Action {
                id: "mail.read".into(),
                definition_digest: "de".repeat(32),
                label: "Read mail".into(),
                effect: Effect::Read,
            }],
            groups: vec![],
            methods: None,
        }],
        computers: vec![COMPUTER_C.into(), COMPUTER_B.into(), COMPUTER_A.into()],
        expires_at_ms: Some(2000),
        replaces: vec!["ff".repeat(16)],
    }
}

fn decode(bytes: &[u8]) -> Result<GrantPayload, cingulate_grant::Refusal> {
    GrantPayload::decode(
        bytes,
        RecordFacts {
            id: GRANT_ID,
            computers: &[COMPUTER_A.into(), COMPUTER_B.into(), COMPUTER_C.into()],
            payload_digest: &format!("{:x}", Sha256::digest(bytes)),
            issued_at_ms: 1000,
        },
    )
}

#[test]
fn rfc8785_string_escaping_and_utf16_member_order() {
    // RFC 8785 sections 3.2.2.2 and 3.2.3, with only integer numbers.
    let raw = r#"{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","😀":"Emoji: Grinning Face","\u0080":"Control","ö":"Latin Small Letter O With Diaeresis","string":"\u20ac$\u000f\nA'B\u0022\u005c\u005c\u0022\/","literals":[null,true,false,4,-7]}"#;
    let expected = concat!(
        r#"{"\r":"Carriage Return","1":"One","literals":[null,true,false,4,-7],"string":"€$\u000f\nA'B\""#,
        r"\\\\",
        r#"\"/","#,
        "\"\u{80}\":\"Control\",\"ö\":\"Latin Small Letter O With Diaeresis\",\"€\":\"Euro Sign\",\"😀\":\"Emoji: Grinning Face\",\"דּ\":\"Hebrew Letter Dalet With Dagesh\"}",
    );
    let input: Value = serde_json::from_str(raw).unwrap();
    assert_eq!(serde_jcs::to_string(&input).unwrap(), expected);
}

#[test]
fn encode_and_decode_project_exact_grant_facts() {
    let payload = GrantPayload::encode(input(), 1000).unwrap();
    let payload = decode(payload.canonical_bytes()).unwrap();
    assert_eq!(payload.kind(), PayloadKind::V1);
    assert_eq!(
        payload.to_grant_facts(1000),
        GrantFacts {
            grant_id: GRANT_ID.into(),
            issued_at_ms: 1000,
            expires_at_ms: Some(2000),
            replaces: vec!["ff".repeat(16)],
            rows: vec![RowFacts {
                row_key: "agent:agent%7Ca%25|connection:mail%7Ca|mail_domain:%2A".into(),
                subject: "connection:mail|a".into(),
                actions: BTreeSet::from(["mail.read".into()]),
                groups: BTreeSet::new(),
            }],
        }
    );
}

#[test]
fn encode_sorts_groups_and_projects_them_separately_from_actions() {
    let mut body = input();
    let row = &mut body.rows[0];
    row.actions.clear();
    row.groups = [
        ("mail.read", "Read", Effect::Read),
        ("mail.change", "Change", Effect::Change),
    ]
    .map(|(id, label, effect)| Group {
        id: id.into(),
        digest: "da".repeat(32),
        label: label.into(),
        effect,
    })
    .to_vec();
    let payload = GrantPayload::encode(body, 1000).unwrap();
    assert_eq!(payload.kind(), PayloadKind::V2);
    let wire: Value = serde_json::from_slice(payload.canonical_bytes()).unwrap();
    assert_eq!(wire["kind"], "grant-payload/v2");
    assert!(wire["rows"][0].get("actions").is_none());
    assert_eq!(wire["rows"][0]["groups"][0]["id"], "mail.change");
    assert_eq!(wire["rows"][0]["groups"][1]["id"], "mail.read");
    let facts = payload.to_grant_facts(1000);
    assert!(facts.rows[0].actions.is_empty());
    assert_eq!(
        facts.rows[0].groups,
        BTreeSet::from([
            ("mail.change".into(), "da".repeat(32)),
            ("mail.read".into(), "da".repeat(32)),
        ])
    );
}

#[test]
fn render_uses_distinct_prefixes_and_compares_final_names() {
    let payload = GrantPayload::encode(input(), 1000).unwrap();
    let mut names = Names::default();
    names.computers.insert(
        COMPUTER_C.into(),
        Name {
            name: format!("Unknown computer ‹{COMPUTER_A}›"),
            source: "paired".into(),
        },
    );
    let card = render(&payload, &names);
    assert_eq!(card.title, "Allow this access?");
    assert_eq!(card.rows[0].reads, ["Read mail"]);
    assert_eq!(card.rows[0].holder.name, "agent|a%");
    assert_eq!(card.rows[0].holder.name_source, "unknown");
    assert_eq!(card.rows[0].resource.as_ref().unwrap().key, "*");
    assert_eq!(card.expert.rows[0].actions[0].id, "mail.read");
    assert_eq!(
        card.expert.rows[0].actions[0].definition_digest,
        "de".repeat(32)
    );
    assert_eq!(card.computers[0].short_id, COMPUTER_A);
    assert_eq!(card.computers[1].short_id, COMPUTER_B);
    assert_eq!(card.computers[2].short_id, "abcd1234");
    assert_eq!(
        card.computers[0].name,
        format!("Unknown computer ‹{COMPUTER_A}›")
    );
    assert_eq!(card.computers[0].name_source, "unknown");
    assert_eq!(card.computers[2].name_source, "paired");
    assert_eq!(
        card.computers.iter().map(|c| c.clash).collect::<Vec<_>>(),
        [true, false, true]
    );
}

#[test]
fn encode_rejects_lossy_expiries_and_duplicate_keys() {
    let mut body = input();
    body.expires_at_ms = Some((1 << 53) + 1);
    let refusal = GrantPayload::encode(body, 1000).unwrap_err();
    assert_eq!(
        (refusal.code, refusal.field.as_str()),
        ("invalid_field", "expires_at_ms")
    );

    let mut body = input();
    body.rows.push(body.rows[0].clone());
    let refusal = GrantPayload::encode(body, 1000).unwrap_err();
    assert_eq!(
        (refusal.code, refusal.field.as_str()),
        ("invalid_field", "rows[1]")
    );
}

#[test]
fn decode_checks_size_canonical_form_and_digest_before_field_grammar() {
    let wrong = RecordFacts {
        id: "wrong",
        computers: &[],
        payload_digest: "wrong",
        issued_at_ms: 1000,
    };
    let oversized = GrantPayload::decode(&vec![b' '; 65537], wrong).unwrap_err();
    assert_eq!(oversized.code, "payload_too_large");
    let noncanonical = GrantPayload::decode(b"{ }", wrong).unwrap_err();
    assert_eq!(noncanonical.code, "payload_not_canonical");
    let invalid = GrantPayload::decode(b"{}", wrong).unwrap_err();
    assert_eq!(invalid.code, "payload_digest_mismatch");
    let invalid = decode(&serde_jcs::to_vec(&json!({"grant_id": "wrong"})).unwrap()).unwrap_err();
    assert_eq!(invalid.code, "grant_id_mismatch");
}
