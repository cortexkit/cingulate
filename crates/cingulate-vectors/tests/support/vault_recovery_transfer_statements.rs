//! Invented samples for reading recovery transfer statements and signed answers.

use std::collections::BTreeMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cingulate_statements::{
    clean_computer_name, Body, Device, Envelope, Party, RecoveryTransferAnswer, Statement,
};
use cortexkit_fleet_records::fingerprint;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::{json, Value};

#[path = "vault_recovery_transfer_cases.rs"]
mod cases;

pub const CORPUS: &str = "vault-recovery-transfer-statements-v1";

fn b64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn document(member: &str, value: Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec_pretty(&json!({"tag": CORPUS, member: value})).unwrap();
    bytes.push(b'\n');
    bytes
}

fn party(value: &Party) -> Value {
    json!({"computer": value.computer, "machine_id": value.machine_id, "name": value.name})
}

fn statement_case(name: &str, statement: &Statement) -> Value {
    let Body::RecoveryTransfer(body) = statement.body() else {
        panic!("wrong sample statement kind")
    };
    let (sender_id, receiver_id) = body.short_ids();
    json!({
        "name": name,
        "statement_b64url": b64(statement.bytes()),
        "sha256": statement.sha256(),
        "facts": {
            "sender": party(&body.sender), "receiver": party(&body.receiver),
            "sender_display_id": sender_id, "receiver_display_id": receiver_id,
            "request_id": body.request_id, "fleet_id": body.fleet_id,
            "recovery_key_id": body.recovery_key_id, "receive_key_sha256": body.receive_key_sha256,
            "request_sha256": body.request_sha256, "issued_at_ms": body.issued_at_ms,
            "expires_at_ms": body.expires_at_ms,
        },
    })
}

fn envelope_case(
    name: &str,
    statement_name: &str,
    statement: &Statement,
    key_byte: u8,
    issue: u64,
) -> (Value, Value) {
    let key = SigningKey::from_slice(&[key_byte; 32]).unwrap();
    let public = key.verifying_key().to_encoded_point(false);
    let local_digest = fingerprint(public.as_bytes());
    let device = if name == "phone" {
        Device::Pairing(cases::PHONE)
    } else {
        Device::ApprovalKey(&local_digest)
    };
    let envelope = Envelope::recovery_transfer(statement, device, issue).unwrap();
    let answer = RecoveryTransferAnswer::decode_b64url(&envelope.b64url(), statement).unwrap();
    let fingerprint = match answer.device() {
        Device::Pairing(value) | Device::ApprovalKey(value) => value,
    };
    let signature: Signature = key.sign(envelope.bytes());
    let case = json!({
        "name": name, "statement": statement_name, "device_fingerprint": fingerprint,
        "issued_at_ms": answer.issued_at_ms, "envelope_b64url": envelope.b64url(),
        "sha256": envelope.sha256(), "signature_b64url": b64(signature.to_der()),
        "public_key_b64url": b64(public.as_bytes()),
    });
    (case, serde_json::from_slice(envelope.bytes()).unwrap())
}

pub fn generate() -> BTreeMap<String, Vec<u8>> {
    let first = Statement::decode(serde_jcs::to_vec(&cases::statement()).unwrap()).unwrap();
    let second =
        Statement::decode(serde_jcs::to_vec(&cases::matching_short_ids()).unwrap()).unwrap();
    let statements = [
        statement_case("distinct-short-ids", &first),
        statement_case("matching-short-ids", &second),
    ];
    let (phone, phone_envelope) =
        envelope_case("phone", "distinct-short-ids", &first, 7, cases::START);
    let (local, _) = envelope_case(
        "local-desktop",
        "matching-short-ids",
        &second,
        8,
        cases::END - 1,
    );

    let refused_statements: Vec<_> = cases::refused_statements()
        .into_iter()
        .map(|(name, bytes)| {
            let text = b64(bytes);
            let error = Statement::decode_b64url(&text).expect_err(name);
            json!({"name": name, "statement_b64url": text, "error": error.name()})
        })
        .collect();
    let refused_envelopes: Vec<_> = cases::refused_envelopes(&phone_envelope).into_iter().map(|(name, bytes)| {
        let text = b64(bytes);
        let error = RecoveryTransferAnswer::decode_b64url(&text, &first).expect_err(name);
        json!({"name": name, "statement": "distinct-short-ids", "envelope_b64url": text, "error": error.name()})
    }).collect();
    let names: Vec<_> = cases::name_cases().into_iter().map(|(name, before)| {
        json!({"name": name, "before": before, "after": clean_computer_name(&before)})
    }).collect();

    BTreeMap::from([
        (
            "statements.json".into(),
            document("cases", json!(statements)),
        ),
        (
            "envelopes.json".into(),
            document("cases", json!([phone, local])),
        ),
        (
            "refusals.json".into(),
            document(
                "cases",
                json!({"statements": refused_statements, "envelopes": refused_envelopes}),
            ),
        ),
        ("names.json".into(), document("cases", json!(names))),
    ])
}
