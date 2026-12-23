use std::{collections::BTreeSet, fs, path::PathBuf};

use cingulate_grant::{
    render, valid_row_key, Action, Decision, Effect, GrantInput, GrantPayload, Holder, Names,
    PayloadKind, RecordFacts, Resource, ResourceKind, RowInput, Subject, SubjectKind,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const CORPUS: &str = "grant-repository-owners-v1";
const ISSUED: i64 = 1_799_999_999_000;
const COMPUTER: &str = "10000000000000000000000000000000";
const EXPECTED_ROW_KEY: &str =
    "agent:agent-example|bot:github_app:20418|repository:github:anna_acme/tools";

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(args.is_empty() || args == ["--check"]);
    let check = !args.is_empty();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors")
        .join(CORPUS);
    if !check {
        fs::create_dir_all(&root).unwrap();
    }
    let files = [
        ("README.md", fs::read(root.join("README.md")).unwrap()),
        (
            "refusals.json",
            formatted(json!({"kind": CORPUS, "cases": refusals()})),
        ),
        (
            "valid.json",
            formatted(json!({"kind": CORPUS, "cases": valid()})),
        ),
    ];
    let sums = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect::<String>()
        .into_bytes();
    if check {
        let actual: BTreeSet<String> = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        let expected: BTreeSet<String> = files
            .iter()
            .map(|(name, _)| (*name).to_owned())
            .chain([String::from("SHA256SUMS")])
            .collect();
        assert_eq!(actual, expected, "{CORPUS} directory entries");
    }
    for (name, bytes) in files.into_iter().chain([("SHA256SUMS", sums)]) {
        let path = root.join(name);
        if check {
            assert_eq!(fs::read(path).unwrap(), bytes, "{CORPUS}/{name}");
        } else if name != "README.md" && fs::read(&path).ok().as_deref() != Some(&bytes) {
            fs::write(path, bytes).unwrap();
        }
    }
    println!(
        "{} 4 {CORPUS} vector files",
        if check { "Checked" } else { "Generated" }
    );
}

fn formatted(value: Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
    bytes.push(b'\n');
    bytes
}

fn input(owner: &str) -> GrantInput {
    GrantInput {
        grant_id: "a1".repeat(16),
        issuer: "claustrum".into(),
        decision: Decision::Use,
        rows: vec![RowInput {
            holder: Holder::Agent {
                agent_id: "agent-example".into(),
                workers: None,
            },
            subject: Subject {
                kind: SubjectKind::Bot,
                destination: None,
                id: "github_app:20418".into(),
            },
            resource: Some(Resource {
                kind: ResourceKind::Repository,
                key: format!("github:{owner}/tools"),
                label: format!("{owner}/tools"),
            }),
            actions: vec![Action {
                id: "github.commit.check_runs".into(),
                definition_digest:
                    "ce310c7ef5212a8c72f74b8edde56e98794550b21ea99d4ee640669757539a07".into(),
                label: "List checks on a commit".into(),
                effect: Effect::Read,
            }],
            groups: vec![],
            methods: None,
        }],
        computers: vec![COMPUTER.into()],
        expires_at_ms: None,
        replaces: Vec::new(),
    }
}

fn valid() -> Vec<Value> {
    let payload = GrantPayload::encode(input("anna_acme"), ISSUED).unwrap();
    assert_eq!(payload.kind(), PayloadKind::V1);
    assert_eq!(payload.rows()[0].row_key(), EXPECTED_ROW_KEY);
    assert!(valid_row_key(EXPECTED_ROW_KEY));
    let bytes = payload.canonical_bytes();
    let digest = format!("{:x}", Sha256::digest(bytes));
    let decoded = GrantPayload::decode(
        bytes,
        RecordFacts {
            id: "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
            computers: &[COMPUTER.into()],
            payload_digest: &digest,
            issued_at_ms: ISSUED,
        },
    )
    .unwrap();
    assert_eq!(decoded, payload);
    let names = Names::default();
    let card = render(&decoded, &names);
    vec![json!({
        "case": "enterprise-managed-user-owner",
        "payload_utf8": std::str::from_utf8(bytes).unwrap(),
        "record": {
            "id": payload.grant_id(),
            "computers": payload.computers(),
            "payload_digest": digest,
            "issued_at_ms": ISSUED,
        },
        "renders": [{
            "mode": "empty",
            "names": names,
            "card_jcs": serde_jcs::to_string(&card).unwrap(),
        }],
    })]
}

fn refusals() -> Vec<Value> {
    let base = GrantPayload::encode(input("anna_acme"), ISSUED).unwrap();
    let base: Value = serde_json::from_slice(base.canonical_bytes()).unwrap();
    [
        ("owner-trailing-underscore", "anna_"),
        ("owner-leading-underscore", "_acme"),
        ("owner-company-code-too-short", "anna_ac"),
        ("owner-company-code-too-long", "anna_acmeacmea"),
        ("owner-hyphen-in-company-code", "anna_ac-me"),
        ("owner-second-underscore", "anna_acme_x"),
    ]
    .map(|(case, owner)| {
        let mut body = base.clone();
        body["rows"][0]["resource"]["key"] = json!(format!("github:{owner}/tools"));
        body["rows"][0]["resource"]["label"] = json!(format!("{owner}/tools"));
        let bytes = serde_jcs::to_vec(&body).unwrap();
        let digest = format!("{:x}", Sha256::digest(&bytes));
        let computers = vec![COMPUTER.to_owned()];
        let error = GrantPayload::decode(
            &bytes,
            RecordFacts {
                id: body["grant_id"].as_str().unwrap(),
                computers: &computers,
                payload_digest: &digest,
                issued_at_ms: ISSUED,
            },
        )
        .expect_err(case);
        assert_eq!(
            (error.code, error.field.as_str()),
            ("invalid_field", "rows[0].resource.key"),
            "{case}"
        );
        json!({
            "case": case,
            "payload_utf8": String::from_utf8(bytes).unwrap(),
            "record": {
                "id": body["grant_id"],
                "computers": computers,
                "payload_digest": digest,
                "issued_at_ms": ISSUED,
            },
            "refusal": error,
        })
    })
    .into_iter()
    .collect()
}
