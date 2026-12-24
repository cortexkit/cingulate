//! The mark `everyday` on a filing, on every kind that may ask for "Verify it's you".

use std::{fs, path::Path};

use cingulate_decode::{AccessRequest, ConsentRequest, Refusal};
use serde_json::{json, Value};

fn sample(file: &str, pointer: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors")
        .join(file);
    let sample: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    sample.pointer(pointer).unwrap().clone()
}

/// Whether the filing is marked, as the decoded request has it.
fn mark(filing: &Value) -> Result<Option<bool>, Refusal> {
    if matches!(
        filing["kind"].as_str(),
        Some("tool_permission" | "macos_permission")
    ) {
        let request = AccessRequest::decode(filing.clone())?;
        let wire = serde_json::to_value(&request).unwrap();
        assert_eq!(request.is_everyday(), wire["everyday"] == true);
        Ok(wire.get("everyday").map(|mark| mark.as_bool().unwrap()))
    } else {
        Ok(ConsentRequest::decode(filing.clone())?.everyday)
    }
}

#[test]
fn every_kind_that_may_ask_for_the_check_takes_the_mark() {
    let filings = [
        sample("elicitation-request-v1/valid/app-grant-once.json", ""),
        sample(
            "consent-card-explanations-v1/package-request.json",
            "/params",
        ),
        sample(
            "basal-flow-install-cards-served-v1/agent-new-request.json",
            "/params",
        ),
        sample("consent-card-no-answer-v1/file-request.json", "/params"),
        sample("sandbox-escape-v1/cases.json", "/file-worker/params"),
        sample("config-plan-files-v1/files-only.json", "/filing/params"),
        sample(
            "desktop-answers-requester-v1/secret-use-api-key-allow.json",
            "/filing/request/params",
        ),
        sample("manifest-binding-v1/filer-request.json", "/params"),
        sample(
            "vault-access-cards-served-v1/enroll-four-grants-filing-request.json",
            "/params",
        ),
        sample(
            "vault-recovery-passkey-served-v1/recovery-passkey-filing-request.json",
            "/params",
        ),
        json!({"kind":"tool_permission", "call_key":"call", "tool":"read", "operation":"read",
            "paths":["/example/report"], "reason":"Read the report", "args_hash":"hash",
            "pattern":"/example/report"}),
        json!({"kind":"macos_permission", "folder":"/example/garden",
            "program":"Garden Planner", "steps":"Open the settings"}),
    ];
    for filing in filings {
        let kind = &filing["kind"];
        assert_eq!(mark(&filing).unwrap(), None, "{kind}");
        for value in [true, false] {
            let mut marked = filing.clone();
            marked["everyday"] = json!(value);
            assert_eq!(mark(&marked).unwrap(), Some(value), "{kind}");
        }
        for value in [Value::Null, json!("true"), json!(1), json!([])] {
            let mut marked = filing.clone();
            marked["everyday"] = value;
            let refusal = mark(&marked).unwrap_err();
            assert_eq!(refusal.code, "elicitation_invalid_request", "{kind}");
            assert_eq!(refusal.message, "everyday must be a boolean", "{kind}");
        }
    }
}

/// A permission card is signed on the device, which asks the person itself.
#[test]
fn a_permission_card_takes_no_mark() {
    let mut filing = sample("bot-grants-served-v1/cases.json", "/cases/0/file/params");
    assert!(mark(&filing).is_ok());
    filing["everyday"] = json!(true);
    assert_eq!(
        mark(&filing).unwrap_err().code,
        "elicitation_invalid_request"
    );
}
