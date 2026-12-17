use std::collections::BTreeSet;

use cingulate_grant::{
    render, Action, Decision, Effect, GrantFacts, GrantInput, GrantPayload, Group, Holder, Name,
    Names, PayloadKind, RecordFacts, Resource, ResourceKind, RowFacts, RowInput, SecretDestination,
    SecretKind, Subject, SubjectKind,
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

fn secret_input() -> GrantInput {
    let mut body = input();
    let row = &mut body.rows[0];
    row.subject = Subject {
        kind: SubjectKind::Secret,
        id: "sudo-password".into(),
        destination: Some(SecretDestination {
            kind: SecretKind::LocalProgram,
            r#use: json!({"program":"sudo","use":"sudo_password","targets":[{"user":"root"}]}),
            machine_id: Some(COMPUTER_B.into()),
        }),
    };
    row.resource = None;
    row.actions = vec![Action {
        id: "use".into(),
        effect: Effect::Send,
        label: "Use this secret".into(),
        definition_digest: "68830269f3dbeae0fb95c89a3522b703a9dde4cfd673c99db667954f3e4f8bbe"
            .into(),
    }];
    body
}

#[test]
fn decode_rejects_invalid_local_program_targets_at_their_paths() {
    let payload = GrantPayload::encode(secret_input(), 1000).unwrap();
    let wire: Value = serde_json::from_slice(payload.canonical_bytes()).unwrap();
    let excessive = (0..17).map(|i| json!({"user":format!("user{i:02}")}));
    let cases = [
        ("empty list", json!([]), ""),
        ("17 targets", Value::Array(excessive.collect()), ""),
        ("duplicate", json!([{"user":"a"},{"user":"a"}]), "[1]"),
        (
            "out of byte order",
            json!([{"user":"A"},{"user":"a"},{"user":"B"}]),
            "[2]",
        ),
        ("empty user", json!([{"user":""}]), "[0].user"),
        ("65 bytes", json!([{"user":"a".repeat(65)}]), "[0].user"),
        ("leading hyphen", json!([{"user":"-root"}]), "[0].user"),
        ("non-ASCII", json!([{"user":"røot"}]), "[0].user"),
        (
            "extra member",
            json!([{"user":"root","extra":true}]),
            "[0].extra",
        ),
    ];
    for (case, targets, suffix) in cases {
        let mut wire = wire.clone();
        wire["rows"][0]["subject"]["destination"]["use"]["targets"] = targets;
        let refusal =
            decode(&serde_jcs::to_vec(&wire).unwrap()).expect_err(&format!("accepted {case}"));
        assert_eq!(refusal.code, "invalid_field", "{case}");
        assert_eq!(
            refusal.field,
            format!("rows[0].subject.destination.use.targets{suffix}"),
            "{case}"
        );
    }
}

#[test]
fn decode_accepts_local_program_target_boundaries_and_byte_order() {
    let payload = GrantPayload::encode(secret_input(), 1000).unwrap();
    let mut wire: Value = serde_json::from_slice(payload.canonical_bytes()).unwrap();
    let targets = [".".to_owned(), "Root".into(), "_".into(), "r-".repeat(32)]
        .into_iter()
        .chain((0..12).map(|i| format!("root{i:02}")))
        .map(|user| json!({"user":user}))
        .collect();
    wire["rows"][0]["subject"]["destination"]["use"]["targets"] = Value::Array(targets);
    decode(&serde_jcs::to_vec(&wire).unwrap()).unwrap();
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
fn render_local_program_names_the_destination_only_computer() {
    let mut body = secret_input();
    body.computers = vec![COMPUTER_A.into()];
    let payload = GrantPayload::encode(body, 1000).unwrap();
    let mut names = Names::default();
    names.computers.insert(
        COMPUTER_B.into(),
        Name {
            name: "Study computer".into(),
            source: "paired".into(),
        },
    );

    for (names, expected_name, expected_source) in [
        (names, "Study computer".into(), "paired"),
        (
            Names::default(),
            format!("Unknown computer ‹{COMPUTER_B}›"),
            "unknown",
        ),
    ] {
        let card = render(&payload, &names);
        assert_eq!(card.computers.len(), 1);
        assert_eq!(card.computers[0].machine_id, COMPUTER_A);
        assert!(card.rows[0].holder.flow.is_none());
        let subject = serde_json::to_value(&card.rows[0].subject).unwrap();
        assert_eq!(
            subject["destination_computer"],
            json!({"name":expected_name,"name_source":expected_source})
        );
        assert_eq!(
            subject["destination_line"],
            format!("Used by sudo on {expected_name}")
        );
    }
}

#[test]
fn render_uses_one_short_id_set_for_the_whole_card() {
    let listed = format!("abcd1234{}", "0".repeat(24));
    let destination_only = format!("abcd1234{}", "f".repeat(24));
    let mut body = secret_input();
    body.computers = vec![listed.clone()];
    body.rows[0]
        .subject
        .destination
        .as_mut()
        .unwrap()
        .machine_id = Some(destination_only);
    let payload = GrantPayload::encode(body, 1000).unwrap();
    let card = render(&payload, &Names::default());

    assert_eq!(card.computers[0].machine_id, listed);
    assert_eq!(card.computers[0].short_id, "abcd12340");
    assert_eq!(card.computers[0].name, "Unknown computer ‹abcd12340›");
    let subject = serde_json::to_value(&card.rows[0].subject).unwrap();
    assert_eq!(
        subject["destination_computer"]["name"],
        "Unknown computer ‹abcd1234f›"
    );
}

#[test]
fn render_omits_destination_computer_without_a_destination_machine() {
    let mut site_login = secret_input();
    site_login.rows[0].subject.destination = Some(SecretDestination {
        kind: SecretKind::SiteLogin,
        r#use: json!({"origin":"https://accounts.example.com"}),
        machine_id: None,
    });
    for body in [input(), site_login] {
        let payload = GrantPayload::encode(body, 1000).unwrap();
        let card = render(&payload, &Names::default());
        let subject = serde_json::to_value(&card.rows[0].subject).unwrap();
        assert!(subject.get("destination_computer").is_none());
    }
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
