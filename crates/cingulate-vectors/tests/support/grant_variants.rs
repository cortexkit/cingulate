#[path = "grant_variants_alternatives.rs"]
pub mod alternatives;
#[path = "grant_variants_batch.rs"]
pub mod batch;
#[allow(dead_code)]
#[path = "grant_secrets_input.rs"]
mod inputs;

use std::{collections::BTreeMap, fs};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_grant::{GrantInput, GrantPayload};
use ck_cingulate::Stamp;
use cortexkit_fleet_records::{Computers, Grant, Record};
use serde_json::{json, Value};

use crate::{grant_card, grant_card_v2, support::Fixture, watch_pending};
use grant_card::{capture, refused, DELIVERY, NOW};

const LOCAL: &str = "10000000000000000000000000000000";
const PAIRED: &str = "20000000000000000000000000000000";
pub const ISSUED: u64 = NOW - 1_000;

pub fn guards() -> Stamp {
    grant_card::filer("claustrum")
}

pub async fn fixture() -> Fixture {
    let f = grant_card::fixture().await;
    f.pin_store_instance(watch_pending::INSTANCE);
    f
}

fn entry(input: GrantInput, delivery: u64) -> Value {
    let payload = GrantPayload::encode(input, ISSUED as i64).unwrap();
    let grant = Grant {
        id: payload.grant_id().into(),
        fleet_id: "12".repeat(16),
        issuer: payload.issuer().into(),
        computers: Computers::Listed(payload.computers().to_vec()),
        payload_digest: payload.payload_digest(),
        issued_at_ms: ISSUED,
        deliver_until_ms: delivery,
    };
    grant_card::encode(grant, &payload)["grant"].clone()
}

fn record(entry: &Value) -> Record {
    Record::decode(
        &URL_SAFE_NO_PAD
            .decode(entry["record_b64url"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap()
}

pub fn signature(entry: &Value, scalar: [u8; 32]) -> Value {
    p256_signature(entry, scalar).0
}

fn p256_signature(entry: &Value, scalar: [u8; 32]) -> (Value, String) {
    let record = record(entry);
    let (signer, public, signature) = grant_card_v2::sign_scalar(&record, scalar);
    let Record::Grant(grant) = record else {
        unreachable!()
    };
    (
        json!({"grant_id":grant.id, "signer":signer,"signature_b64url":URL_SAFE_NO_PAD.encode(signature)}),
        public,
    )
}

fn assert_container(container: &Value, entry: &Value, signature: &Value) {
    grant_card::assert_container_bytes(
        &URL_SAFE_NO_PAD.decode(container.as_str().unwrap()).unwrap(),
        &json!({"grant":entry}),
        &URL_SAFE_NO_PAD
            .decode(signature["signature_b64url"].as_str().unwrap())
            .unwrap(),
    );
}

pub fn outbox(f: &Fixture) -> Vec<String> {
    f.sql()
        .prepare("SELECT grant_id FROM grant_card_outbox ORDER BY grant_id")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn id(file: &Value) -> &str {
    file["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("filing failed: {file}"))
}

pub fn features(variant: &str) -> Value {
    json!([
        "grant-card",
        "grant-card-groups",
        "grant-card-secrets",
        variant
    ])
}

async fn requester_get(f: &Fixture, id: &str) -> Value {
    capture(f, &guards(), "consent.get", json!({"elicitation_id":id})).await
}

async fn filing_refusals(f: &Fixture, inputs: Vec<(&str, Value, &str)>) -> Vec<Value> {
    let mut cases = vec![];
    for (name, body, field) in inputs {
        let file = capture(f, &guards(), "consent.request", body).await;
        refused(&file, "elicitation_invalid_request", field);
        cases.push(json!({"case":name,"field":field,"exchange":file}));
    }
    cases
}

pub fn write_files(corpus: &str, files: BTreeMap<&str, Vec<u8>>, check: bool) {
    let root = crate::support::corpus(corpus);
    if check {
        assert_eq!(fs::read_dir(&root).unwrap().count(), files.len());
    }
    for (name, bytes) in &files {
        let path = root.join(name);
        if check {
            assert_eq!(fs::read(path).unwrap(), *bytes, "{corpus}/{name}");
        } else if *name != "README.md" && fs::read(&path).ok().as_deref() != Some(bytes) {
            fs::write(path, bytes).unwrap();
        }
    }
    println!(
        "{} {} {corpus} vector files",
        if check { "Checked" } else { "Generated" },
        files.len()
    );
}
