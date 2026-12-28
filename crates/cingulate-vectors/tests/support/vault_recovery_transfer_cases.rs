use serde_json::{json, Value};

pub(super) const START: u64 = 1_700_000_000_000;
pub(super) const END: u64 = START + 3_600_000;
pub(super) const PHONE: &str = "631968a1641a33ad3b7d67095a32da5e";

pub(super) fn statement() -> Value {
    json!({
        "v": "ck-vault-recovery-transfer-statement/v1",
        "request_id": "a1".repeat(16),
        "sender": {"computer": "fed-computer:9a1b770246dc582398a10d395abc782d",
            "machine_id": "290d6c6d47130e08ad8c4de6889cbd56", "name": "Café Oak"},
        "receiver": {"computer": "fed-computer:cc397b399340c1ac6b296d73747a14d6",
            "machine_id": "c42f2a834c601937fb0e503a8c139e35", "name": "Lake Desk 🦆"},
        "fleet_id": "7d91e375254a9bef94a2d9ce5382e165",
        "recovery_key_id": "9d46a003f15d0ec76713dcbbdcf540be",
        "receive_key_sha256": "89af".repeat(16),
        "request_sha256": "532d".repeat(16),
        "issued_at_ms": START,
        "expires_at_ms": END,
    })
}

pub(super) fn matching_short_ids() -> Value {
    let mut value = statement();
    value["request_id"] = json!("0c".repeat(16));
    value["receive_key_sha256"] = json!("adf0".repeat(16));
    value["request_sha256"] = json!("ab09".repeat(16));
    value["receiver"]["computer"] = json!("fed-computer:cc397b399340c1ac6b296d735abc782d");
    value["receiver"]["name"] = json!("Café Oak");
    value
}

pub(super) fn refused_statements() -> Vec<(&'static str, Vec<u8>)> {
    let mut cases = Vec::new();
    for (name, member, bad) in [
        ("request-id-uppercase", "request_id", json!("AA".repeat(16))),
        (
            "receive-key-digest-short",
            "receive_key_sha256",
            json!("a".repeat(63)),
        ),
        ("expiry-at-start", "expires_at_ms", json!(START)),
        ("expiry-over-an-hour", "expires_at_ms", json!(END + 1)),
        ("time-as-string", "issued_at_ms", json!(START.to_string())),
        ("unknown-member", "note", json!("not signed")),
    ] {
        let mut value = statement();
        value[member] = bad;
        cases.push((name, serde_jcs::to_vec(&value).unwrap()));
    }
    for (name, member, bad) in [
        (
            "same-computer",
            "computer",
            statement()["sender"]["computer"].clone(),
        ),
        (
            "same-machine-id",
            "machine_id",
            statement()["sender"]["machine_id"].clone(),
        ),
        ("joined-emoji-in-name", "name", json!("Coder 👩\u{200d}💻")),
    ] {
        let mut value = statement();
        value["receiver"][member] = bad;
        cases.push((name, serde_jcs::to_vec(&value).unwrap()));
    }
    let mut missing = statement();
    missing.as_object_mut().unwrap().remove("sender");
    cases.push(("missing-sender", serde_jcs::to_vec(&missing).unwrap()));
    let text = serde_jcs::to_string(&statement()).unwrap();
    cases.push(("trailing-newline", format!("{text}\n").into_bytes()));
    cases.push((
        "repeated-expiry",
        format!("{{\"expires_at_ms\":{END},{}", &text[1..]).into_bytes(),
    ));
    cases.push((
        "floating-point-time",
        text.replace(&START.to_string(), &format!("{START}.0"))
            .into_bytes(),
    ));
    cases
}

pub(super) fn refused_envelopes(valid: &Value) -> Vec<(&'static str, Vec<u8>)> {
    let mut cases = Vec::new();
    for (name, member, bad) in [
        ("before-issue", "issued_at_ms", json!(START - 1)),
        ("at-expiry", "issued_at_ms", json!(END)),
        ("decline-is-not-signed", "decision", json!("decline")),
        ("wrong-request-id", "request_id", json!("bb".repeat(16))),
        ("wrong-digest", "statement_sha256", json!("cc".repeat(32))),
        (
            "wrong-fingerprint-length",
            "device_fingerprint",
            json!("a".repeat(33)),
        ),
        (
            "unknown-version",
            "v",
            json!("ck-vault-recovery-transfer-envelope/v2"),
        ),
        ("unknown-member", "extra", json!(true)),
    ] {
        let mut value = valid.clone();
        value[member] = bad;
        cases.push((name, serde_jcs::to_vec(&value).unwrap()));
    }
    let mut missing = valid.clone();
    missing.as_object_mut().unwrap().remove("decision");
    cases.push(("missing-decision", serde_jcs::to_vec(&missing).unwrap()));
    let text = serde_jcs::to_string(valid).unwrap();
    cases.push((
        "repeated-decision",
        format!("{{\"decision\":\"allow\",{}", &text[1..]).into_bytes(),
    ));
    cases.push(("trailing-newline", format!("{text}\n").into_bytes()));
    cases
}

pub(super) fn name_cases() -> Vec<(&'static str, String)> {
    vec![
        ("unchanged", "Lake Desk 🦆".into()),
        (
            "trim-and-strip",
            "\u{a0}Caf\u{ad}é\u{202e} Oak\u{3000}".into(),
        ),
        ("remove-emoji-joiner", "Coder 👩\u{200d}💻".into()),
        (
            "trim-after-truncation",
            format!("{}\u{2009}and one more", "é".repeat(63)),
        ),
        ("no-normalization", "Cafe\u{301}".into()),
        ("empty-after-cleaning", " \u{200b}\u{3000}".into()),
    ]
}
