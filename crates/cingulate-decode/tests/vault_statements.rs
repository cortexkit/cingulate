//! How a card's vault statements are refused, and what a stored card may keep.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cingulate_decode::{ConsentRequest, Refusal, SecretUse, VaultAccess};
use cingulate_statements::{Body, Statement};
use serde_json::{json, Value};

const GENERIC: &str = "invalid secret approval statement or envelope";

fn samples() -> Value {
    serde_json::from_str(include_str!(
        "../../../test-vectors/vault-statements-v1/statements.json"
    ))
    .unwrap()
}

/// A sample statement after `change`.
fn changed(name: &str, change: impl FnOnce(&mut Value)) -> String {
    let samples = samples();
    let sample = samples["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|sample| sample["name"] == name)
        .unwrap();
    let bytes = URL_SAFE_NO_PAD
        .decode(sample["statement_b64url"].as_str().unwrap())
        .unwrap();
    let mut statement = serde_json::from_slice(&bytes).unwrap();
    change(&mut statement);
    URL_SAFE_NO_PAD.encode(serde_jcs::to_vec(&statement).unwrap())
}

fn card(statement_b64url: &str) -> SecretUse {
    serde_json::from_value(json!({"items": [
        {"request_id": "01HF7YAT000000000000000001", "statement_b64url": statement_b64url},
    ]}))
    .unwrap()
}

fn assert_refused(refusal: Refusal, message: &str) {
    assert_eq!(refusal.code, "elicitation_invalid_request");
    assert_eq!(refusal.message, message);
}

#[test]
fn a_stored_card_stays_answerable_although_a_new_one_would_refuse() {
    for (name, member, value, message) in [
        ("use-v1-api-key", "coverage", json!("everyone"), GENERIC),
        ("use-v4-api-key", "durations", json!(["permanent"]), GENERIC),
        (
            "use-v1-login",
            "use",
            json!({"origin": "http://x.test"}),
            "secret_use.items[0] statement use.origin must be an HTTPS origin",
        ),
    ] {
        let stored = card(&changed(name, |statement| statement[member] = value));
        assert_refused(stored.statements().unwrap_err(), message);
        assert_eq!(
            stored.answer("decline", None, None).unwrap().decision,
            "decline",
            "{name}: {member}"
        );
    }
}

#[test]
fn malformed_rules_are_named_and_an_unknown_version_is_not() {
    let malformed = |v: &str| {
        card(&changed("use-v3-several-rules", |statement| {
            statement["v"] = json!(v);
            statement["use"]["rules"] = json!("x.test");
        }))
    };
    assert_refused(
        malformed("ck-secret-use-statement/v3")
            .statements()
            .unwrap_err(),
        "secret_use.items[0] statement use.rules must be an array",
    );
    assert_refused(
        malformed("ck-secret-use-statement/v9")
            .statements()
            .unwrap_err(),
        GENERIC,
    );
}

#[test]
fn vault_access_names_another_version_and_another_kind() {
    let another_version = changed("vault-access-grant", |statement| {
        statement["v"] = json!("ck-vault-access-statement/v2")
    });
    let unknown_member = changed("vault-access-grant", |statement| {
        statement["note"] = json!("hello")
    });
    for (statement_b64url, problem) in [
        (another_version, "statement version"),
        (changed("use-v1-api-key", |_| {}), "statement version"),
        (unknown_member, "statement_b64url"),
        ("not base64".into(), "statement_b64url"),
    ] {
        let card = VaultAccess { statement_b64url };
        assert_refused(
            card.deadline_and_digest().unwrap_err(),
            &format!("invalid vault_access {problem}"),
        );
    }
}

/// Two uses on one card can come from one chat only. Otherwise a late answer has
/// no chat that could be told.
#[test]
fn a_card_for_two_chats_names_none() {
    let filing: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/secret-use-approval-v2/filer-request.json"
    ))
    .unwrap();
    let mut card = filing["params"].clone();
    let request = ConsentRequest::decode(card.clone()).unwrap();
    assert_eq!(request.asking_scope().unwrap().reference, "H");

    let second = &mut card["secret_use"]["items"][1]["statement_b64url"];
    let bytes = URL_SAFE_NO_PAD.decode(second.as_str().unwrap()).unwrap();
    let mut statement: Value = serde_json::from_slice(&bytes).unwrap();
    statement["scope"]["ref"] = json!("another-chat");
    *second = json!(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&statement).unwrap()));
    let request = ConsentRequest::decode(card).unwrap();
    assert_eq!(request.asking_scope(), None);
}

fn recovery_transfer_entry() -> Value {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/vault-recovery-transfer-statements-v1/statements.json"
    ))
    .unwrap();
    let encoded = &vectors["cases"][0]["statement_b64url"];
    let statement = Statement::decode_b64url(encoded.as_str().unwrap()).unwrap();
    assert!(matches!(statement.body(), Body::RecoveryTransfer(_)));
    json!({"request_id": statement.request_id(), "statement_b64url": encoded})
}

fn known_filing(sample: &str) -> Value {
    let filing: Value = serde_json::from_str(sample).unwrap();
    let filing = filing["params"].clone();
    ConsentRequest::decode(filing.clone()).unwrap();
    filing
}

#[test]
fn a_secret_use_filing_refuses_a_recovery_transfer_statement() {
    let mut filing = known_filing(include_str!(
        "../../../test-vectors/secret-use-approval-v2/filer-request.json"
    ));
    filing["secret_use"]["items"][0] = recovery_transfer_entry();
    assert_refused(ConsentRequest::decode(filing).unwrap_err(), GENERIC);
}

#[test]
fn a_flow_install_filing_refuses_a_recovery_transfer_statement() {
    let mut filing = known_filing(include_str!(
        "../../../test-vectors/flow-install-secrets-v1/filing.json"
    ));
    filing["flow_install"]["secrets"][0] = recovery_transfer_entry();
    let refusal = ConsentRequest::decode(filing).unwrap_err();
    assert_eq!(refusal.code, "elicitation_invalid_flow_secrets");
    assert_eq!(refusal.message, "invalid flow secret statements");
}

#[test]
fn a_vault_access_filing_refuses_a_recovery_transfer_statement() {
    let mut filing = known_filing(include_str!("../../../test-vectors/vault-access-cards-served-v1/grant-with-computer-filing-request.json"));
    filing["vault_access"]["statement_b64url"] =
        recovery_transfer_entry()["statement_b64url"].clone();
    assert_refused(
        ConsentRequest::decode(filing).unwrap_err(),
        "invalid vault_access statement version",
    );
}
