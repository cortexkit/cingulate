//! Cards with several statements, and the envelopes that approve them.

mod support;

use cingulate_statements::{
    Device, Duration, Envelope, EnvelopeError, SetProblem, Statement, StatementError, StatementSet,
};
use serde_json::{json, Value};
use support::*;

const FLEET: Device = Device::ApprovalKey(APPROVAL_KEY);
const HOME: Device = Device::Pairing(PAIRING);

fn card(statements: &[String]) -> Result<StatementSet, (Option<usize>, SetProblem)> {
    let ids: Vec<_> = statements
        .iter()
        .map(|encoded| request_id(encoded))
        .collect();
    StatementSet::decode(
        ids.iter()
            .map(String::as_str)
            .zip(statements.iter().map(String::as_str)),
    )
    .map_err(|error| (error.index, error.error))
}

/// The statement as the `n`th entry of a card, with a change of its own.
fn entry(statement: &str, n: u64, change: impl FnOnce(&mut Value)) -> String {
    changed(statement, |value| {
        value["request_id"] = json!(format!("01HF7YAT0000000000000001{n:02}"));
        change(value);
    })
}

fn same(statement: &str, n: u64) -> String {
    entry(statement, n, |_| {})
}

#[test]
fn a_card_has_one_vault_one_asking_computer_and_one_asker() {
    let set = card(&[
        same(AGENT_V1, 0),
        entry(AGENT_V1, 1, |s| {
            s["request_expires_at_ms"] = json!(1_700_000_500_000_u64)
        }),
        same(AGENT_V1, 2),
    ])
    .unwrap();
    assert_eq!(set.statements().len(), 3);
    assert_eq!(set.expires_at_ms(), 1_700_000_500_000);
    // An automation's card mixes its three kinds of statement.
    card(&[
        same(FLOW_V1, 0),
        same(CREDENTIAL_V1, 1),
        same(CONNECT_V1, 2),
    ])
    .unwrap();
    card(&[same(CREDENTIAL_V2, 0), same(CONNECT_V2, 1)]).unwrap();
    card(&[encode(ACCESS_V1.as_bytes())]).unwrap();

    let other = "fed-computer:33333333333333333333333333333333";
    let first = |statement| same(statement, 0);
    for (statements, problem) in [
        (
            [
                first(AGENT_V1),
                entry(AGENT_V1, 1, |s| s["member_id"] = json!(other)),
            ],
            SetProblem::Vault,
        ),
        (
            [
                first(AGENT_V2),
                entry(AGENT_V2, 1, |s| s["asking_member_id"] = json!(other)),
            ],
            SetProblem::AskingComputer,
        ),
        (
            [first(AGENT_V1), same(AGENT_V2, 1)],
            SetProblem::AskingComputer,
        ),
        (
            [first(FLOW_V2), same(CONNECT_V1, 1)],
            SetProblem::AskingComputer,
        ),
        (
            [
                first(AGENT_V1),
                entry(AGENT_V1, 1, |s| s["agent_id"] = json!("agent-B")),
            ],
            SetProblem::Asker,
        ),
        (
            [
                first(AGENT_V1),
                entry(AGENT_V1, 1, |s| s["agent_id"] = Value::Null),
            ],
            SetProblem::Asker,
        ),
        (
            [
                first(FLOW_V1),
                entry(CONNECT_V1, 1, |s| s["flow"]["version"] = json!(8)),
            ],
            SetProblem::Asker,
        ),
        ([first(AGENT_V1), same(LOCAL_V1, 1)], SetProblem::Mixed),
        ([first(AGENT_V1), same(FLOW_V1, 1)], SetProblem::Mixed),
        ([first(LOCAL_V1), same(FLOW_V1, 1)], SetProblem::Mixed),
        ([first(AGENT_V1), same(AGENT_V4, 1)], SetProblem::Mode),
        ([first(LOCAL_V2), same(LOCAL_V1, 1)], SetProblem::Mode),
        (
            [first(CREDENTIAL_V1), same(CONNECT_V2, 1)],
            SetProblem::Mode,
        ),
        ([first(AGENT_V1), first(AGENT_V1)], SetProblem::Repeated),
        (
            [first(AGENT_V1), encode(ACCESS_V1.as_bytes())],
            SetProblem::Mixed,
        ),
        (
            [
                encode(ACCESS_V1.as_bytes()),
                changed(ACCESS_V1, |s| s["request_id"] = json!("cd".repeat(32))),
            ],
            SetProblem::Mixed,
        ),
        (
            [
                first(AGENT_V1),
                entry(AGENT_V1, 1, |s| {
                    s["v"] = json!("ck-secret-use-statement/v5")
                }),
            ],
            SetProblem::Statement(StatementError::UnknownVersion),
        ),
    ] {
        assert_eq!(card(&statements).unwrap_err(), (Some(1), problem));
    }
}

#[test]
fn a_card_has_1_to_16_entries_under_their_own_ids() {
    let many = |count| (0..count).map(|n| same(AGENT_V1, n)).collect::<Vec<_>>();
    card(&many(16)).unwrap();
    for count in [0, 17] {
        assert_eq!(card(&many(count)).unwrap_err(), (None, SetProblem::Count));
    }
    let encoded = same(AGENT_V1, 0);
    let error = StatementSet::decode([("01HF7YAT000000000000000199", encoded.as_str())]);
    assert_eq!(error.unwrap_err().error, SetProblem::RequestId);
}

#[test]
fn a_statement_alone_is_a_set_of_one() {
    let encoded = encode(AGENT_V4.as_bytes());
    let set = StatementSet::from(Statement::decode_b64url(&encoded).unwrap());
    assert_eq!(set, card(&[encoded]).unwrap());
}

#[test]
fn an_envelope_is_exactly_the_canonical_document() {
    let set = card(&[encode(AGENT_V1.as_bytes())]).unwrap();
    let envelope = Envelope::secret_use(&set, &[0], Duration::Hour, HOME, NOW).unwrap();
    // The vault's own published sample for this statement.
    let expected = r#"{"decision":"allow","device_fingerprint":"11111111111111111111111111111111","duration":"hour","grant_expires_at_ms":1700003600000,"issued_at_ms":1700000000000,"items":[{"request_id":"01HF7YAT000000000000000001","statement_sha256":"de3174feb14cf2e29ec73080df785ee615749d638cc81bed9aae48079d0cb81b"}],"v":"ck-secret-use-envelope/v1"}"#;
    assert_eq!(envelope.bytes(), expected.as_bytes());
    assert_eq!(envelope.b64url(), encode(expected.as_bytes()));
    assert_eq!(
        envelope.sha256(),
        "7bcd68a3ec5698ad9c9d11e0efa1d67ef7e7aa6ee18c56d963d5f6b18014f180"
    );

    let access = Statement::decode(ACCESS_V1.as_bytes().to_vec()).unwrap();
    let envelope = Envelope::vault_access(&access, HOME, NOW).unwrap();
    let expected = format!(
        r#"{{"decision":"allow","device_fingerprint":"{PAIRING}","issued_at_ms":1700000000000,"request_id":"{}","statement_sha256":"{}","v":"ck-vault-access-envelope/v1"}}"#,
        "ab".repeat(32),
        access.sha256(),
    );
    assert_eq!(String::from_utf8_lossy(envelope.bytes()), expected);
}

fn json(envelope: &Envelope) -> Value {
    serde_json::from_slice(envelope.bytes()).unwrap()
}

#[test]
fn each_duration_sets_the_end_of_the_grant() {
    let home = card(&[same(AGENT_V1, 0)]).unwrap();
    let flow = card(&[same(FLOW_V1, 0)]).unwrap();
    for (set, duration, word, end) in [
        (&home, Duration::Once, "once", 1_700_000_600_000_u64),
        (&home, Duration::Hour, "hour", 1_700_003_600_000),
        (&home, Duration::Session, "session", 1_700_086_400_000),
        (&home, Duration::Permanent, "permanent", 0),
        (&flow, Duration::Version, "version", 0),
    ] {
        let envelope = json(&Envelope::secret_use(set, &[0], duration, HOME, NOW).unwrap());
        assert_eq!(envelope["duration"], word);
        assert_eq!(envelope["grant_expires_at_ms"], end, "{word}");
    }
    // Also on a computer that shares permissions, the hour starts with the yes.
    let fleet = entry(AGENT_V4, 0, |statement| {
        statement["durations"] = json!(["once", "hour"]);
    });
    let fleet = card(&[fleet]).unwrap();
    let envelope = json(&Envelope::secret_use(&fleet, &[0], Duration::Hour, FLEET, NOW).unwrap());
    assert_eq!(envelope["duration"], "hour");
    assert_eq!(envelope["grant_expires_at_ms"], NOW + 3_600_000);
}

#[test]
fn every_statement_takes_its_own_kind_of_fingerprint() {
    for (name, statement) in ALL {
        let read = Statement::decode(statement.as_bytes().to_vec()).unwrap();
        let build = |device| {
            if name == "ACCESS_V1" {
                return Envelope::vault_access(&read, device, NOW);
            }
            let set = card(&[encode(statement.as_bytes())]).unwrap();
            Envelope::secret_use(&set, &[0], read.durations()[0], device, NOW)
        };
        let fleet = [
            "AGENT_V4",
            "LOGIN_V4",
            "LOCAL_V2",
            "CREDENTIAL_V2",
            "CONNECT_V2",
        ]
        .contains(&name);
        let (right, wrong) = if fleet { (FLEET, HOME) } else { (HOME, FLEET) };
        build(right).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(build(wrong), Err(EnvelopeError::DeviceKind), "{name}");
        let malformed = if fleet {
            [APPROVAL_KEY.to_uppercase(), PAIRING.into(), String::new()].map(Err)
        } else {
            [
                PAIRING.replace('1', "A"),
                APPROVAL_KEY.into(),
                String::new(),
            ]
            .map(Ok)
        };
        for fingerprint in &malformed {
            let device = match fingerprint {
                Ok(pairing) => Device::Pairing(pairing),
                Err(key) => Device::ApprovalKey(key),
            };
            assert_eq!(build(device), Err(EnvelopeError::Fingerprint), "{name}");
        }
    }
}

#[test]
fn the_selection_names_statements_that_offer_the_duration() {
    let set = card(&[
        same(AGENT_V1, 0),
        entry(AGENT_V1, 1, |s| s["durations"] = json!(["once"])),
        same(AGENT_V1, 2),
    ])
    .unwrap();
    let build =
        |allowed: &[usize], duration| Envelope::secret_use(&set, allowed, duration, HOME, NOW);
    let envelope = json(&build(&[0, 2], Duration::Permanent).unwrap());
    let ids: Vec<_> = envelope["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["request_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        ["01HF7YAT000000000000000100", "01HF7YAT000000000000000102"]
    );
    for (allowed, duration, error) in [
        (&[][..], Duration::Once, EnvelopeError::Selection),
        (&[0, 0], Duration::Once, EnvelopeError::Selection),
        (&[3], Duration::Once, EnvelopeError::Selection),
        (&[0, 1], Duration::Permanent, EnvelopeError::Duration),
        (&[0], Duration::Version, EnvelopeError::Duration),
    ] {
        assert_eq!(build(allowed, duration), Err(error), "{allowed:?}");
    }

    let flow = card(&[same(FLOW_V1, 0), same(CONNECT_V1, 1)]).unwrap();
    let build =
        |allowed: &[usize]| Envelope::secret_use(&flow, allowed, Duration::Version, HOME, NOW);
    build(&[1, 0]).unwrap();
    assert_eq!(build(&[0]), Err(EnvelopeError::Partial));
}

#[test]
fn an_envelope_is_issued_before_the_earliest_end() {
    let set = card(&[
        same(AGENT_V1, 0),
        entry(AGENT_V1, 1, |s| {
            s["request_expires_at_ms"] = json!(1_700_000_500_000_u64)
        }),
    ])
    .unwrap();
    // The card ends with its earliest statement, also when that one is declined.
    let build = |at| Envelope::secret_use(&set, &[0], Duration::Once, HOME, at);
    build(1_700_000_499_999).unwrap();
    assert_eq!(build(1_700_000_500_000), Err(EnvelopeError::IssuedAt));

    const LARGEST: u64 = (1 << 53) - 1;
    let late = card(&[entry(AGENT_V1, 0, |s| {
        s["request_expires_at_ms"] = json!(LARGEST)
    })])
    .unwrap();
    let build = |duration, at| Envelope::secret_use(&late, &[0], duration, HOME, at);
    build(Duration::Permanent, LARGEST - 1).unwrap();
    build(Duration::Once, LARGEST - 600_000).unwrap();
    for (duration, at) in [
        (Duration::Once, LARGEST - 599_999),
        (Duration::Permanent, LARGEST),
        (Duration::Permanent, u64::MAX),
        (Duration::Session, u64::MAX),
    ] {
        assert_eq!(build(duration, at), Err(EnvelopeError::IssuedAt), "{at}");
    }

    let access = Statement::decode(ACCESS_V1.as_bytes().to_vec()).unwrap();
    Envelope::vault_access(&access, HOME, 1_700_003_599_999).unwrap();
    assert_eq!(
        Envelope::vault_access(&access, HOME, 1_700_003_600_000),
        Err(EnvelopeError::IssuedAt)
    );
}

#[test]
fn vault_access_and_secrets_have_envelopes_of_their_own() {
    let access = card(&[encode(ACCESS_V1.as_bytes())]).unwrap();
    assert_eq!(
        Envelope::secret_use(&access, &[0], Duration::Once, HOME, NOW),
        Err(EnvelopeError::StatementKind)
    );
    let secret = Statement::decode(AGENT_V1.as_bytes().to_vec()).unwrap();
    assert_eq!(
        Envelope::vault_access(&secret, HOME, NOW),
        Err(EnvelopeError::StatementKind)
    );
}
