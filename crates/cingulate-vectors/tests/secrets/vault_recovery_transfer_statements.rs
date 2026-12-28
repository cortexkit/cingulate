use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cingulate_statements::{Device, RecoveryTransferAnswer, Statement};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{support, vault_recovery_transfer_statements as samples, whole_corpus};

#[test]
fn recovery_transfer_samples_regenerate_byte_for_byte() {
    whole_corpus::check(&support::corpus(samples::CORPUS), samples::generate());
}

#[test]
fn the_recorded_phone_and_local_approval_signatures_verify_over_the_exact_envelopes() {
    let statements = support::vector(samples::CORPUS, "statements.json");
    let envelopes = support::vector(samples::CORPUS, "envelopes.json");
    let envelopes = envelopes["cases"].as_array().unwrap();
    assert_eq!(envelopes.len(), 2);
    let decode = |row: &Value, member: &str| {
        URL_SAFE_NO_PAD
            .decode(row[member].as_str().unwrap())
            .unwrap()
    };
    for (row, is_phone) in envelopes.iter().zip([true, false]) {
        let statement = statements["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|statement| statement["name"] == row["statement"])
            .unwrap();
        let statement = Statement::decode(decode(statement, "statement_b64url")).unwrap();
        let public_key = decode(row, "public_key_b64url");
        let signature = Signature::from_der(&decode(row, "signature_b64url")).unwrap();
        VerifyingKey::from_sec1_bytes(&public_key)
            .unwrap()
            .verify(&decode(row, "envelope_b64url"), &signature)
            .unwrap();
        let answer = RecoveryTransferAnswer::decode_b64url(
            row["envelope_b64url"].as_str().unwrap(),
            &statement,
        )
        .unwrap();
        let fingerprint = row["device_fingerprint"].as_str().unwrap();
        if is_phone {
            assert_eq!(row["name"], "phone");
            assert_eq!(answer.device(), Device::Pairing(fingerprint));
        } else {
            assert_eq!(row["name"], "local-desktop");
            assert_eq!(fingerprint, format!("{:x}", Sha256::digest(public_key)));
            assert_eq!(answer.device(), Device::ApprovalKey(fingerprint));
        }
    }
}
