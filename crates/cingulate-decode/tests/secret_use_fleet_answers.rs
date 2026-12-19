//! Answers to secret-use cards whose statements are fleet statements
//! (`ck-secret-use-statement/v4`, `ck-secret-local-use-statement/v2`). The
//! filing vault grants a fleet statement only after verifying the device's
//! signature, so an allow without one must be refused rather than stored.

use cingulate_decode::SecretUse;
use serde_json::Value;

fn sample(json: &str) -> Value {
    serde_json::from_str(json).unwrap()
}

/// A recorded fleet filing and its signed answer from the fleet corpus.
fn fleet_case(filing: &str, answer: &str) -> (SecretUse, String, String) {
    let filing = sample(filing);
    let answer = sample(answer);
    let body: SecretUse = serde_json::from_value(filing["params"]["secret_use"].clone()).unwrap();
    let params = &answer["params"];
    (
        body,
        params["envelope_b64url"].as_str().unwrap().to_owned(),
        params["signature_b64url"].as_str().unwrap().to_owned(),
    )
}

fn fleet_cases() -> [(&'static str, (SecretUse, String, String)); 3] {
    [
        (
            "v4",
            fleet_case(
                include_str!("../../../test-vectors/secret-use-fleet-statements-v1/v4-filing.json"),
                include_str!("../../../test-vectors/secret-use-fleet-statements-v1/v4-answer.json"),
            ),
        ),
        (
            "local-v2",
            fleet_case(
                include_str!(
                    "../../../test-vectors/secret-use-fleet-statements-v1/local-v2-filing.json"
                ),
                include_str!(
                    "../../../test-vectors/secret-use-fleet-statements-v1/local-v2-answer.json"
                ),
            ),
        ),
        (
            "local-v2-ssh",
            fleet_case(
                include_str!(
                    "../../../test-vectors/secret-use-fleet-statements-v1/local-v2-ssh-filing.json"
                ),
                include_str!(
                    "../../../test-vectors/secret-use-fleet-statements-v1/local-v2-ssh-answer.json"
                ),
            ),
        ),
    ]
}

#[test]
fn fleet_allow_without_signature_is_refused() {
    for (name, (body, envelope, _)) in fleet_cases() {
        for refusal in [
            body.answer_with_signature("allow", None, Some(&envelope), None)
                .unwrap_err(),
            body.answer("allow", None, Some(&envelope)).unwrap_err(),
        ] {
            assert_eq!(refusal.code, "elicitation_invalid_answer", "{name}");
            assert_eq!(refusal.reason, Some("envelope_invalid"), "{name}");
            assert_eq!(
                refusal.message, "a fleet secret-use answer requires signature_b64url",
                "{name}"
            );
        }
    }
}

#[test]
fn fleet_allow_with_signature_is_still_accepted() {
    for (name, (body, envelope, signature)) in fleet_cases() {
        let answer = body
            .answer_with_signature("allow", None, Some(&envelope), Some(&signature))
            .unwrap_or_else(|refusal| panic!("{name}: {refusal}"));
        assert_eq!(answer.decision, "allow", "{name}");
        assert_eq!(answer.envelope_b64url.as_deref(), Some(envelope.as_str()));
        assert_eq!(answer.signature_b64url.as_deref(), Some(signature.as_str()));
    }
}

#[test]
fn fleet_decline_needs_no_envelope_or_signature() {
    for (name, (body, _, _)) in fleet_cases() {
        let answer = body
            .answer_with_signature("decline", None, None, None)
            .unwrap_or_else(|refusal| panic!("{name}: {refusal}"));
        assert_eq!(answer.decision, "decline", "{name}");
        assert!(answer.items.iter().all(|item| item.decision == "decline"));
        assert_eq!(answer.envelope_sha256, None, "{name}");
    }
}

#[test]
fn forwarded_allow_keeps_the_unsigned_envelope_route() {
    // A v1 statement answered on the paired phone's route with only an envelope.
    let recorded = sample(include_str!(
        "../../../test-vectors/secret-use-envelope-v1/legacy-envelope-only-answer.json"
    ));
    let elicitation = &recorded["reply"]["result"]["elicitation"];
    let body: SecretUse = serde_json::from_value(elicitation["secretUse"].clone()).unwrap();
    let device = elicitation["answeredDevice"].as_str().unwrap();
    let envelope = recorded["params"]["envelope_b64url"].as_str().unwrap();
    let answer = body
        .answer_with_signature("allow", Some(device), Some(envelope), None)
        .unwrap();
    assert_eq!(answer.decision, "allow");
    assert_eq!(answer.duration.as_deref(), Some("once"));
    assert!(answer.items.iter().all(|item| item.decision == "allow"));
    assert!(answer.envelope_sha256.is_some());
    assert_eq!(answer.envelope_b64url, None);
    assert_eq!(answer.signature_b64url, None);
}
