#[path = "../tests/support/grant_payload_v2.rs"]
mod inputs;
#[path = "../tests/support/grant_secrets_input.rs"]
mod secret_inputs;
#[path = "grant_payload_secrets/generate.rs"]
mod secrets;

use std::{fs, path::PathBuf};

use cingulate_grant::{render, GrantInput, GrantPayload, Names, PayloadKind, RecordFacts};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const CORPUS: &str = "grant-payload-v2";
const CORPUS_VAULT: &str = "grant-payload-v2.1";
const ISSUED: i64 = inputs::ISSUED as i64;

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(args.is_empty() || args == ["--check"]);
    let check = !args.is_empty();
    for (corpus, valid, refusals) in [
        (CORPUS, valid_for(false), refusals_for(false)),
        (CORPUS_VAULT, valid_for(true), refusals_for(true)),
        (secrets::CORPUS, secrets::valid(), secrets::refusals()),
    ] {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors")
            .join(corpus);
        let files = [
            ("README.md", fs::read(root.join("README.md")).unwrap()),
            (
                "refusals.json",
                formatted(json!({"kind": corpus, "cases": refusals})),
            ),
            (
                "valid.json",
                formatted(json!({"kind": corpus, "cases": valid})),
            ),
        ];
        let sums = files
            .iter()
            .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
            .collect::<String>();
        for (name, bytes) in files.into_iter().chain([("SHA256SUMS", sums.into_bytes())]) {
            let path = root.join(name);
            if check {
                assert_eq!(fs::read(path).unwrap(), bytes, "{corpus}/{name}");
            } else if name != "README.md" && fs::read(&path).ok().as_deref() != Some(&bytes) {
                fs::write(path, bytes).unwrap();
            }
        }
        println!(
            "{} 4 {corpus} vector files",
            if check { "Checked" } else { "Generated" }
        );
    }
}

fn formatted(value: Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
    bytes.push(b'\n');
    bytes
}

fn encode(input: GrantInput) -> GrantPayload {
    GrantPayload::encode(input, ISSUED).unwrap()
}

fn wire(input: GrantInput) -> Value {
    serde_json::from_slice(encode(input).canonical_bytes()).unwrap()
}

fn valid_for(vault: bool) -> Vec<Value> {
    let use_groups = encode(if vault {
        inputs::use_groups_vault()
    } else {
        inputs::use_groups()
    });
    let mixed = encode(if vault {
        inputs::mixed_vault()
    } else {
        inputs::mixed()
    });
    let keep_existing = encode(if vault {
        inputs::keep_existing_vault()
    } else {
        inputs::keep_existing()
    });
    assert_eq!(keep_existing.rows().len(), 37);
    assert!(keep_existing
        .rows()
        .iter()
        .all(|row| row.groups().len() == 3));

    let mut actions_only = wire(if vault {
        inputs::mixed_vault()
    } else {
        inputs::mixed()
    });
    actions_only["rows"].as_array_mut().unwrap().remove(0);
    let actions_only = serde_jcs::to_vec(&actions_only).unwrap();
    [
        ("use-group-only", use_groups.canonical_bytes()),
        ("mixed-and-v1-shaped-rows", mixed.canonical_bytes()),
        ("keep-existing-37-rows", keep_existing.canonical_bytes()),
        ("only-v1-shaped-rows", &actions_only),
    ]
    .map(|(case, bytes)| {
        let wire: Value = serde_json::from_slice(bytes).unwrap();
        let id = wire["grant_id"].as_str().unwrap();
        let computers = serde_json::from_value::<Vec<String>>(wire["computers"].clone()).unwrap();
        let digest = format!("{:x}", Sha256::digest(bytes));
        let payload = GrantPayload::decode(bytes, RecordFacts {
            id, computers: &computers, payload_digest: &digest, issued_at_ms: ISSUED,
        }).unwrap();
        assert_eq!(payload.kind(), PayloadKind::V2);
        let names = Names::default();
        let card = render(&payload, &names);
        if case == "mixed-and-v1-shaped-rows" {
            if vault {
                assert_eq!(
                    card.rows[0].reads,
                    ["Read", inputs::VAULT_ACTION_LABEL]
                );
                assert_eq!(card.rows[1].reads, [inputs::VAULT_ACTION_LABEL]);
            } else {
                assert_eq!(card.rows[0].reads, ["Read", "Read check runs"]);
                assert_eq!(card.rows[1].reads, ["Read check runs"]);
            }
            assert!(card.rows[1].groups.is_empty());
            assert!(card.expert.rows[1].groups.is_empty());
        }
        json!({
            "case": case,
            "payload_utf8": std::str::from_utf8(bytes).unwrap(),
            "record": {"id": id, "computers": computers, "payload_digest": digest, "issued_at_ms": ISSUED},
            "renders": [{"mode": "empty", "names": names, "card_jcs": serde_jcs::to_string(&card).unwrap()}],
        })
    }).to_vec()
}

fn refuse_into(
    cases: &mut Vec<Value>,
    base: &Value,
    case: &str,
    field: &str,
    edit: impl FnOnce(&mut Value),
) {
    let mut body = base.clone();
    edit(&mut body);
    let bytes = serde_jcs::to_vec(&body).unwrap();
    let id = body["grant_id"].as_str().unwrap();
    let computers = vec![inputs::LOCAL.into()];
    let digest = format!("{:x}", Sha256::digest(&bytes));
    let error = GrantPayload::decode(
        &bytes,
        RecordFacts {
            id,
            computers: &computers,
            payload_digest: &digest,
            issued_at_ms: ISSUED,
        },
    )
    .unwrap_err();
    assert_eq!(
        (error.code, error.field.as_str()),
        ("invalid_field", field),
        "{case}"
    );
    cases.push(json!({
        "case": case,
        "payload_utf8": String::from_utf8(bytes).unwrap(),
        "record": {"id": id, "computers": computers, "payload_digest": digest, "issued_at_ms": ISSUED},
        "refusal": error,
    }));
}

fn refusals_for(vault: bool) -> Vec<Value> {
    let base = wire(if vault {
        inputs::use_groups_vault()
    } else {
        inputs::use_groups()
    });
    let mixed = wire(if vault {
        inputs::mixed_vault()
    } else {
        inputs::mixed()
    });
    let mut cases = Vec::new();
    refuse_into(
        &mut cases,
        &base,
        "v1-with-groups",
        "rows[0].groups",
        |body| {
            body["rows"][0]["actions"] = mixed["rows"][0]["actions"].clone();
            body["kind"] = json!("grant-payload/v1");
        },
    );
    refuse_into(
        &mut cases,
        &base,
        "empty-groups",
        "rows[0].groups",
        |body| {
            body["rows"][0]["groups"] = json!([]);
        },
    );
    refuse_into(
        &mut cases,
        &base,
        "empty-actions-with-groups",
        "rows[0].actions",
        |body| {
            body["rows"][0]["actions"] = json!([]);
        },
    );
    refuse_into(
        &mut cases,
        &base,
        "unsorted-groups",
        "rows[0].groups[1].id",
        |body| {
            body["rows"][0]["groups"].as_array_mut().unwrap().swap(0, 1);
        },
    );
    refuse_into(
        &mut cases,
        &base,
        "duplicate-group-id",
        "rows[0].groups[1].id",
        |body| {
            body["rows"][0]["groups"][1]["id"] = body["rows"][0]["groups"][0]["id"].clone();
        },
    );
    refuse_into(&mut cases, &base, "nine-groups", "rows[0].groups", |body| {
        let template = body["rows"][0]["groups"][0].clone();
        body["rows"][0]["groups"] = Value::Array(
            (0..9)
                .map(|i| {
                    let mut group = template.clone();
                    group["id"] = json!(format!("github.group.example-{i}"));
                    group
                })
                .collect(),
        );
    });
    refuse_into(
        &mut cases,
        &base,
        "bad-group-digest",
        "rows[0].groups[0].digest",
        |body| {
            body["rows"][0]["groups"][0]["digest"] = json!("AA".repeat(32));
        },
    );
    refuse_into(
        &mut cases,
        &base,
        "bad-group-effect",
        "rows[0].groups[0].effect",
        |body| {
            body["rows"][0]["groups"][0]["effect"] = json!("write");
        },
    );
    refuse_into(
        &mut cases,
        &base,
        "bad-group-id",
        "rows[0].groups[0].id",
        |body| {
            body["rows"][0]["groups"][0]["id"] = json!("github.group\nread");
        },
    );
    refuse_into(
        &mut cases,
        &base,
        "neither-actions-nor-groups",
        "rows[0]",
        |body| {
            body["rows"][0].as_object_mut().unwrap().remove("groups");
        },
    );
    refuse_into(&mut cases, &base, "unknown-kind", "kind", |body| {
        body["kind"] = json!("grant-payload/v3");
    });
    cases
}
