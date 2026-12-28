use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cingulate_statements::{
    clean_computer_name, Body, Device, Duration, Envelope, EnvelopeError, RecoveryTransferAnswer,
    SetProblem, Statement, StatementError, StatementSet,
};
use serde_json::{json, Value};

const START: u64 = 10_000;
const END: u64 = START + 3_600_000;
const PHONE: &str = "aabbccddaabbccddaabbccddaabbccdd";
const LOCAL: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn written() -> Value {
    json!({
        "v": "ck-vault-recovery-transfer-statement/v1",
        "request_id": "a1".repeat(16),
        "sender": {"computer": format!("fed-computer:{}", "ab".repeat(16)),
            "machine_id": "bc".repeat(16), "name": "Álamo"},
        "receiver": {"computer": format!("fed-computer:{}", "cd".repeat(16)),
            "machine_id": "de".repeat(16), "name": "Oak 🌳"},
        "fleet_id": "ad".repeat(16),
        "recovery_key_id": "ae".repeat(16),
        "receive_key_sha256": "af".repeat(32),
        "request_sha256": "ba".repeat(32),
        "issued_at_ms": START,
        "expires_at_ms": END,
    })
}

fn canonical(value: &Value) -> Vec<u8> {
    serde_jcs::to_vec(value).unwrap()
}

fn read(value: &Value) -> Result<Statement, StatementError> {
    Statement::decode(canonical(value))
}

fn change(mut value: Value, pointer: &str, changed: Value) -> Value {
    *value.pointer_mut(pointer).unwrap() = changed;
    value
}

#[test]
fn a_transfer_preserves_its_members_and_has_no_offered_durations_or_fleet_mode() {
    let value = written();
    let statement = read(&value).unwrap();
    assert_eq!(statement.bytes(), canonical(&value));
    assert_eq!(statement.request_id(), value["request_id"]);
    assert_eq!(statement.expires_at_ms(), END);
    assert!(statement.durations().is_empty());
    assert!(!statement.is_fleet());
    let Body::RecoveryTransfer(body) = statement.body() else {
        panic!("wrong body")
    };
    assert_eq!(body.request_id, value["request_id"]);
    assert_eq!(body.sender.computer, value["sender"]["computer"]);
    assert_eq!(body.sender.machine_id, value["sender"]["machine_id"]);
    assert_eq!(body.sender.name, value["sender"]["name"]);
    assert_eq!(body.receiver.computer, value["receiver"]["computer"]);
    assert_eq!(body.receiver.machine_id, value["receiver"]["machine_id"]);
    assert_eq!(body.receiver.name, value["receiver"]["name"]);
    assert_eq!(body.fleet_id, value["fleet_id"]);
    assert_eq!(body.recovery_key_id, value["recovery_key_id"]);
    assert_eq!(body.receive_key_sha256, value["receive_key_sha256"]);
    assert_eq!(body.request_sha256, value["request_sha256"]);
    assert_eq!((body.issued_at_ms, body.expires_at_ms), (START, END));
    assert_eq!(body.short_ids(), ("abababab".into(), "cdcdcdcd".into()));
}

#[test]
fn equal_short_ids_show_both_whole_fingerprints_without_the_prefix() {
    let receiver = format!("{}abababab", "cd".repeat(12));
    let statement = read(&change(
        written(),
        "/receiver/computer",
        json!(format!("fed-computer:{receiver}")),
    ))
    .unwrap();
    let Body::RecoveryTransfer(body) = statement.body() else {
        panic!("wrong body")
    };
    assert_eq!(body.short_ids(), ("ab".repeat(16), receiver));
}

#[test]
fn each_hex_member_refuses_one_character_too_few_or_many_uppercase_and_nonhex() {
    for (pointer, member, prefix, length) in [
        ("/request_id", "request_id", "", 32),
        ("/fleet_id", "fleet_id", "", 32),
        ("/recovery_key_id", "recovery_key_id", "", 32),
        ("/receive_key_sha256", "receive_key_sha256", "", 64),
        ("/request_sha256", "request_sha256", "", 64),
        ("/sender/computer", "sender.computer", "fed-computer:", 32),
        (
            "/receiver/computer",
            "receiver.computer",
            "fed-computer:",
            32,
        ),
        ("/sender/machine_id", "sender.machine_id", "", 32),
        ("/receiver/machine_id", "receiver.machine_id", "", 32),
    ] {
        for (c, count) in [
            ("f", length - 1),
            ("f", length + 1),
            ("F", length),
            ("g", length),
        ] {
            let value = change(
                written(),
                pointer,
                json!(format!("{prefix}{}", c.repeat(count))),
            );
            assert_eq!(
                read(&value),
                Err(StatementError::RecoveryTransfer(member)),
                "{member}: {c} × {count}"
            );
        }
    }
    for (pointer, member) in [
        ("/sender/computer", "sender.computer"),
        ("/receiver/computer", "receiver.computer"),
    ] {
        let value = change(
            written(),
            pointer,
            json!(format!("computer:{}", "f".repeat(32))),
        );
        assert_eq!(read(&value), Err(StatementError::RecoveryTransfer(member)));
    }
}

#[test]
fn the_computers_and_machine_ids_must_both_differ_even_in_retained_statements() {
    for (pointer, member, sender_key) in [
        ("/receiver/computer", "receiver.computer", "computer"),
        ("/receiver/machine_id", "receiver.machine_id", "machine_id"),
    ] {
        let value = change(written(), pointer, written()["sender"][sender_key].clone());
        assert_eq!(read(&value), Err(StatementError::RecoveryTransfer(member)));
        let encoded = URL_SAFE_NO_PAD.encode(canonical(&value));
        assert_eq!(
            Statement::decode_retained(&encoded).unwrap_err(),
            StatementError::RecoveryTransfer(member)
        );
    }
}

#[test]
fn the_end_is_later_than_the_start_and_at_most_one_hour_after_it() {
    for end in [0, START - 1, START, END + 1] {
        assert_eq!(
            read(&change(written(), "/expires_at_ms", json!(end))),
            Err(StatementError::RecoveryTransfer("expires_at_ms"))
        );
    }
    for (start, end) in [
        (0, 1),
        (START, START + 1),
        (START, END),
        ((1_u64 << 53) - 2, (1_u64 << 53) - 1),
    ] {
        let value = change(written(), "/issued_at_ms", json!(start));
        assert!(read(&change(value, "/expires_at_ms", json!(end))).is_ok());
    }
}

#[test]
fn both_times_refuse_floats_strings_negative_and_unsafe_integers() {
    for pointer in ["/issued_at_ms", "/expires_at_ms"] {
        for (bad, expected) in [
            (json!(10001.0), StatementError::Number),
            (json!("10001"), StatementError::Members),
            (json!(-1), StatementError::Number),
            (json!(1_u64 << 53), StatementError::Number),
        ] {
            let bytes = if bad.is_f64() {
                // Canonical JSON would write an integer-valued float as an integer.
                serde_json::to_vec(&change(written(), pointer, bad)).unwrap()
            } else {
                canonical(&change(written(), pointer, bad))
            };
            assert_eq!(Statement::decode(bytes), Err(expected), "{pointer}");
        }
    }
}

#[test]
fn all_statement_and_party_members_are_required_and_objects_are_closed() {
    for object in ["", "/sender", "/receiver"] {
        for member in written()
            .pointer(object)
            .unwrap()
            .as_object()
            .unwrap()
            .keys()
        {
            let mut value = written();
            value
                .pointer_mut(object)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove(member);
            assert_eq!(
                read(&value),
                Err(StatementError::Members),
                "missing {object}/{member}"
            );
        }
        let mut value = written();
        value.pointer_mut(object).unwrap()["unexpected"] = json!(true);
        assert_eq!(
            read(&value),
            Err(StatementError::Members),
            "unknown in {object}"
        );
    }
    assert_eq!(
        read(&change(
            written(),
            "/v",
            json!("ck-vault-recovery-transfer-statement/v2")
        )),
        Err(StatementError::UnknownVersion)
    );
}

#[test]
fn repeated_members_and_noncanonical_statement_bytes_are_refused() {
    let text = String::from_utf8(canonical(&written())).unwrap();
    for raw in [
        format!("{text}\n"),
        format!("{{\"request_id\":\"{}\",{}", "a1".repeat(16), &text[1..]),
        text.replace(
            "\"name\":\"Álamo\"",
            "\"name\":\"Álamo\",\"name\":\"Álamo\"",
        ),
    ] {
        assert_eq!(
            Statement::decode(raw.into_bytes()),
            Err(StatementError::NotCanonical)
        );
    }
    assert_eq!(
        Statement::decode_b64url(&format!("{}=", URL_SAFE_NO_PAD.encode(text))),
        Err(StatementError::Encoding)
    );
}

fn assert_name_refused(name: &str) {
    for (pointer, member) in [
        ("/sender/name", "sender.name"),
        ("/receiver/name", "receiver.name"),
    ] {
        assert_eq!(
            read(&change(written(), pointer, json!(name))),
            Err(StatementError::RecoveryTransfer(member))
        );
    }
}

#[test]
fn both_ends_of_each_forbidden_character_range_are_stripped_even_inside_names() {
    for (first, last) in [
        (0x0000, 0x001f),
        (0x007f, 0x009f),
        (0x00ad, 0x00ad),
        (0x061c, 0x061c),
        (0x180e, 0x180e),
        (0x200b, 0x200f),
        (0x2028, 0x202e),
        (0x2060, 0x206f),
        (0xfeff, 0xfeff),
        (0xfff9, 0xfffb),
        (0xe0000, 0xe007f),
    ] {
        for ch in [
            char::from_u32(first).unwrap(),
            char::from_u32(last).unwrap(),
        ] {
            let name = format!("A{ch}B");
            assert_eq!(
                clean_computer_name(&name).as_deref(),
                Some("AB"),
                "U+{:04X}",
                ch as u32
            );
            assert_name_refused(&name);
        }
    }
}

#[test]
fn each_listed_whitespace_is_trimmed_at_either_edge_and_empty_names_are_refused() {
    for ch in [
        '\t', '\n', '\u{b}', '\u{c}', '\r', ' ', '\u{85}', '\u{a0}', '\u{1680}', '\u{2000}',
        '\u{2001}', '\u{2002}', '\u{2003}', '\u{2004}', '\u{2005}', '\u{2006}', '\u{2007}',
        '\u{2008}', '\u{2009}', '\u{200a}', '\u{2028}', '\u{2029}', '\u{202f}', '\u{205f}',
        '\u{3000}',
    ] {
        for name in [format!("{ch}A"), format!("A{ch}")] {
            assert_eq!(clean_computer_name(&name).as_deref(), Some("A"));
            assert_name_refused(&name);
        }
    }
    for name in ["", " \u{200d}\u{3000}"] {
        assert_eq!(clean_computer_name(name), None);
        assert_name_refused(name);
    }
    assert_eq!(
        clean_computer_name("A\u{200a}B").as_deref(),
        Some("A\u{200a}B")
    );
}

#[test]
fn names_count_unicode_scalars_trim_again_after_truncation_and_do_not_normalize() {
    let exactly = "🌳".repeat(64);
    let longer = format!("{exactly}x");
    assert!(read(&change(written(), "/sender/name", json!(exactly))).is_ok());
    assert_name_refused(&longer);
    assert_eq!(clean_computer_name(&longer), Some(exactly));
    let sixty_three = "é".repeat(63);
    assert_eq!(
        clean_computer_name(&format!("{sixty_three}\u{200a}x")),
        Some(sixty_three)
    );
    assert_eq!(clean_computer_name("e\u{301}").as_deref(), Some("e\u{301}"));
}

#[test]
fn the_name_helper_removes_the_emoji_joiner_but_the_reader_will_not_repair_it() {
    let joined = "Coder 👩\u{200d}💻";
    assert_eq!(clean_computer_name(joined).as_deref(), Some("Coder 👩💻"));
    assert_name_refused(joined);
    assert!(read(&change(written(), "/sender/name", json!("Coder 👩💻"))).is_ok());
}

fn answer_value(statement: &Statement) -> Value {
    json!({
        "v": "ck-vault-recovery-transfer-envelope/v1",
        "decision": "allow",
        "request_id": statement.request_id(),
        "statement_sha256": statement.sha256(),
        "device_fingerprint": PHONE,
        "issued_at_ms": START,
    })
}

fn decode_answer(
    value: &Value,
    statement: &Statement,
) -> Result<RecoveryTransferAnswer, EnvelopeError> {
    RecoveryTransferAnswer::decode_b64url(&URL_SAFE_NO_PAD.encode(canonical(value)), statement)
}

#[test]
fn each_device_builds_the_exact_envelope_and_reads_back_as_its_own_kind() {
    let statement = read(&written()).unwrap();
    for (device, fingerprint) in [
        (Device::Pairing(PHONE), PHONE),
        (Device::ApprovalKey(LOCAL), LOCAL),
    ] {
        let envelope = Envelope::recovery_transfer(&statement, device, START).unwrap();
        let expected = change(
            answer_value(&statement),
            "/device_fingerprint",
            json!(fingerprint),
        );
        assert_eq!(envelope.bytes(), canonical(&expected));
        let answer = RecoveryTransferAnswer::decode_b64url(&envelope.b64url(), &statement).unwrap();
        assert_eq!(answer.device(), device);
        assert_eq!(answer.issued_at_ms, START);
    }
    for device in [
        Device::Pairing(LOCAL),
        Device::ApprovalKey(PHONE),
        Device::Pairing(&PHONE.to_uppercase()),
        Device::ApprovalKey(&LOCAL.to_uppercase()),
    ] {
        assert_eq!(
            Envelope::recovery_transfer(&statement, device, START),
            Err(EnvelopeError::Fingerprint)
        );
    }
}

#[test]
fn envelope_time_starts_at_the_statement_start_and_ends_just_before_expiry() {
    let statement = read(&written()).unwrap();
    for (time, valid) in [
        (START - 1, false),
        (START, true),
        (END - 1, true),
        (END, false),
    ] {
        let built = Envelope::recovery_transfer(&statement, Device::Pairing(PHONE), time);
        let decoded = decode_answer(
            &change(answer_value(&statement), "/issued_at_ms", json!(time)),
            &statement,
        );
        if valid {
            let envelope = built.unwrap();
            let answer = decoded.unwrap();
            assert_eq!(answer.issued_at_ms, time);
            assert_eq!(
                RecoveryTransferAnswer::decode_b64url(&envelope.b64url(), &statement).unwrap(),
                answer
            );
        } else {
            assert_eq!(built, Err(EnvelopeError::IssuedAt));
            assert_eq!(decoded, Err(EnvelopeError::IssuedAt));
        }
    }
}

#[test]
fn envelope_refuses_the_wrong_version_decision_request_id_digest_or_fingerprint() {
    let statement = read(&written()).unwrap();
    for (pointer, bad, error) in [
        (
            "/v",
            json!("ck-vault-access-envelope/v1"),
            EnvelopeError::UnknownVersion,
        ),
        ("/decision", json!("decline"), EnvelopeError::Decision),
        (
            "/request_id",
            json!("02".repeat(16)),
            EnvelopeError::RequestId,
        ),
        (
            "/statement_sha256",
            json!("ab".repeat(32)),
            EnvelopeError::StatementDigest,
        ),
        (
            "/device_fingerprint",
            json!("a".repeat(31)),
            EnvelopeError::Fingerprint,
        ),
        (
            "/device_fingerprint",
            json!("a".repeat(33)),
            EnvelopeError::Fingerprint,
        ),
        (
            "/device_fingerprint",
            json!("a".repeat(63)),
            EnvelopeError::Fingerprint,
        ),
        (
            "/device_fingerprint",
            json!("a".repeat(65)),
            EnvelopeError::Fingerprint,
        ),
        (
            "/device_fingerprint",
            json!(PHONE.to_uppercase()),
            EnvelopeError::Fingerprint,
        ),
        (
            "/device_fingerprint",
            json!(LOCAL.to_uppercase()),
            EnvelopeError::Fingerprint,
        ),
        ("/issued_at_ms", json!("10000"), EnvelopeError::Members),
        ("/issued_at_ms", json!(10000.25), EnvelopeError::Number),
        ("/issued_at_ms", json!(-1), EnvelopeError::Number),
        ("/issued_at_ms", json!(1_u64 << 53), EnvelopeError::Number),
    ] {
        assert_eq!(
            decode_answer(&change(answer_value(&statement), pointer, bad), &statement),
            Err(error),
            "{pointer}"
        );
    }
}

#[test]
fn the_envelope_object_is_closed_and_requires_every_member_exactly_once() {
    let statement = read(&written()).unwrap();
    let value = answer_value(&statement);
    for member in value.as_object().unwrap().keys() {
        let mut missing = value.clone();
        missing.as_object_mut().unwrap().remove(member);
        assert_eq!(
            decode_answer(&missing, &statement),
            Err(EnvelopeError::Members),
            "missing {member}"
        );
    }
    let mut unknown = value.clone();
    unknown["signature"] = json!("outside the envelope");
    assert_eq!(
        decode_answer(&unknown, &statement),
        Err(EnvelopeError::Members)
    );
    let text = String::from_utf8(canonical(&value)).unwrap();
    let duplicate = format!("{{\"decision\":\"allow\",{}", &text[1..]);
    for raw in [duplicate, format!("{text}\n")] {
        assert_eq!(
            RecoveryTransferAnswer::decode_b64url(&URL_SAFE_NO_PAD.encode(raw), &statement),
            Err(EnvelopeError::NotCanonical)
        );
    }
}

#[test]
fn envelope_size_precedes_encoding_and_padded_or_noncanonical_base64url_is_refused() {
    let statement = read(&written()).unwrap();
    let padded = format!(
        "{}=",
        URL_SAFE_NO_PAD.encode(canonical(&answer_value(&statement)))
    );
    let invalid_bits = "e31"; // A noncanonical base64url spelling of `{}`.
    let not_json = URL_SAFE_NO_PAD.encode("not JSON");
    for encoded in [padded.as_str(), invalid_bits, not_json.as_str()] {
        assert_eq!(
            RecoveryTransferAnswer::decode_b64url(encoded, &statement),
            Err(EnvelopeError::Encoding)
        );
    }
    let oversized = URL_SAFE_NO_PAD.encode("x".repeat(16_385));
    assert_eq!(
        RecoveryTransferAnswer::decode_b64url(&oversized, &statement),
        Err(EnvelopeError::TooLarge)
    );
    let within_limit = URL_SAFE_NO_PAD.encode("x".repeat(16_384));
    assert_eq!(
        RecoveryTransferAnswer::decode_b64url(&within_limit, &statement),
        Err(EnvelopeError::Encoding)
    );
}

fn vault_access() -> Value {
    json!({
        "v": "ck-vault-access-statement/v1", "request_id": "fe".repeat(32),
        "op_sha256": "ec".repeat(32), "principal": "enrolled:garden", "kind": "grant",
        "grants": [{"selector_kind": "exact", "selector": "signing:garden", "operation": "read"}],
        "issued_at_ms": START, "expires_at_ms": END,
    })
}

#[test]
fn a_statement_set_accepts_one_transfer_but_not_two_or_a_mixed_set() {
    let other = change(written(), "/request_id", json!("ee".repeat(16)));
    let first = written();
    let access = vault_access();
    let entry = |value: &Value| URL_SAFE_NO_PAD.encode(canonical(value));
    let (a, b, c) = (entry(&first), entry(&other), entry(&access));
    let a = (first["request_id"].as_str().unwrap(), a.as_str());
    let b = (other["request_id"].as_str().unwrap(), b.as_str());
    let c = (access["request_id"].as_str().unwrap(), c.as_str());
    let set = StatementSet::decode([a]).unwrap();
    assert_eq!(set.statements(), &[read(&first).unwrap()]);
    for entries in [[a, b], [a, c], [c, a]] {
        let error = StatementSet::decode(entries).unwrap_err();
        assert_eq!((error.index, error.error), (Some(1), SetProblem::Mixed));
    }
}

#[test]
fn existing_envelope_builders_refuse_a_transfer_and_its_envelope_refuses_other_statements() {
    let transfer = read(&written()).unwrap();
    let access = read(&vault_access()).unwrap();
    let device = Device::Pairing(PHONE);
    assert_eq!(
        Envelope::secret_use(
            &StatementSet::from(transfer.clone()),
            &[0],
            Duration::Once,
            device,
            START
        ),
        Err(EnvelopeError::StatementKind)
    );
    assert_eq!(
        Envelope::vault_access(&transfer, device, START),
        Err(EnvelopeError::StatementKind)
    );
    assert_eq!(
        Envelope::recovery_transfer(&access, device, START),
        Err(EnvelopeError::StatementKind)
    );
    assert_eq!(
        decode_answer(&answer_value(&transfer), &access),
        Err(EnvelopeError::StatementKind)
    );
}
