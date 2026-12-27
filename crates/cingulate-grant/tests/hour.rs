//! The permission for an hour that starts with the person's yes.

use cingulate_grant::{
    hour_grant, Action, Decision, Effect, GrantInput, GrantPayload, Holder, RecordFacts, RowInput,
    SecretDestination, SecretKind, Subject, SubjectKind,
};
use cortexkit_fleet_records::{Computers, Grant, Record};
use serde_json::{json, Value};

const BASE_ID: &str = "0123456789abcdef0123456789abcdef";
const HOUR_ID: &str = "fedcba9876543210fedcba9876543210";
const FILED: i64 = 1_798_355_420_000;
const HOUR: i64 = 3_600_000;

fn input() -> GrantInput {
    GrantInput {
        grant_id: BASE_ID.into(),
        issuer: "claustrum".into(),
        decision: Decision::Use,
        rows: vec![RowInput {
            holder: Holder::Agent {
                agent_id: "agent-cedar".into(),
                workers: Some(false),
            },
            subject: Subject {
                kind: SubjectKind::Secret,
                id: "garden-key".into(),
                destination: Some(SecretDestination {
                    kind: SecretKind::AgentApiKey,
                    r#use: json!({"location":"authorization_bearer",
                        "host":"api.example.test","path_prefix":"/notes"}),
                    machine_id: None,
                }),
            },
            resource: None,
            actions: vec![Action {
                id: "use".into(),
                definition_digest:
                    "68830269f3dbeae0fb95c89a3522b703a9dde4cfd673c99db667954f3e4f8bbe".into(),
                label: "Use this secret".into(),
                effect: Effect::Send,
            }],
            groups: vec![],
            methods: None,
        }],
        computers: vec!["10".repeat(16)],
        expires_at_ms: None,
        replaces: vec![],
    }
}

fn base(input: GrantInput) -> (Grant, GrantPayload) {
    let payload = GrantPayload::encode(input, FILED).unwrap();
    let record = Grant {
        id: payload.grant_id().into(),
        fleet_id: "ab".repeat(16),
        issuer: payload.issuer().into(),
        computers: Computers::Listed(payload.computers().to_vec()),
        payload_digest: payload.payload_digest(),
        issued_at_ms: FILED as u64,
        deliver_until_ms: (FILED + 48 * HOUR) as u64,
    };
    (record, payload)
}

#[test]
fn only_the_id_the_times_and_the_digest_differ_from_the_base() {
    let (base, payload) = base(input());
    let yes = FILED + 23 * HOUR + 17;
    let (record, hour) = hour_grant(&base, &payload, HOUR_ID, yes).unwrap();

    let read = |bytes: &[u8]| serde_json::from_slice::<Value>(bytes).unwrap();
    let mut expected = read(payload.canonical_bytes());
    expected["grant_id"] = json!(HOUR_ID);
    expected["expires_at_ms"] = json!(yes + HOUR);
    assert_eq!(read(hour.canonical_bytes()), expected);

    let mut expected = read(&Record::Grant(base).canonical_bytes().unwrap());
    expected["id"] = json!(HOUR_ID);
    expected["issued_at_ms"] = json!(yes);
    expected["deliver_until_ms"] = json!(yes + HOUR);
    expected["payload_digest"] = json!(hour.payload_digest());
    let bytes = Record::Grant(record.clone()).canonical_bytes().unwrap();
    assert_eq!(read(&bytes), expected);

    // A guard reads both like every other permission.
    assert_eq!(Record::decode(&bytes).unwrap(), Record::Grant(record));
    let facts = RecordFacts {
        id: HOUR_ID,
        computers: &["10".repeat(16)],
        payload_digest: &hour.payload_digest(),
        issued_at_ms: yes,
    };
    assert_eq!(
        GrantPayload::decode(hour.canonical_bytes(), facts).unwrap(),
        hour
    );
    assert_eq!(hour.rows()[0].row_key(), payload.rows()[0].row_key());
}

#[test]
fn a_time_before_the_base_or_out_of_range_is_refused() {
    let (base, payload) = base(input());
    let at = |ms| hour_grant(&base, &payload, HOUR_ID, ms).map(|(record, _)| record.issued_at_ms);
    assert_eq!(at(FILED), Ok(FILED as u64));
    for ms in [FILED - 1, 0, -1, i64::MIN, i64::MAX, (1 << 53) - HOUR] {
        assert_eq!(at(ms).unwrap_err().field, "issued_at_ms", "{ms}");
    }
}

type Change = fn(&mut GrantInput);

#[test]
fn only_one_lasting_permission_of_a_fonso_alone_can_be_the_base() {
    fn holder(input: &mut GrantInput, holder: Holder) {
        input.rows[0].holder = holder;
    }
    let cases: [(&str, Change); 7] = [
        ("decision", |i| i.decision = Decision::KeepExisting),
        ("expires_at_ms", |i| i.expires_at_ms = Some(FILED + HOUR)),
        ("computers", |i| i.computers.push("20".repeat(16))),
        ("replaces", |i| i.replaces = vec!["cd".repeat(16)]),
        ("rows", |i| {
            let mut second = i.rows[0].clone();
            second.subject.id = "meadow-key".into();
            i.rows.push(second);
        }),
        ("rows[0].holder", |i| {
            holder(
                i,
                Holder::Agent {
                    agent_id: "agent-cedar".into(),
                    workers: Some(true),
                },
            )
        }),
        ("rows[0].subject.kind", |i| {
            holder(
                i,
                Holder::Agent {
                    agent_id: "agent-cedar".into(),
                    workers: None,
                },
            );
            i.rows[0].subject = Subject {
                kind: SubjectKind::Package,
                id: "@example/garden".into(),
                destination: None,
            };
        }),
    ];
    for (field, change) in cases {
        let mut input = input();
        change(&mut input);
        let (base, payload) = base(input);
        let refusal = hour_grant(&base, &payload, HOUR_ID, FILED).unwrap_err();
        assert_eq!(refusal.field, field);
    }
}

#[test]
fn the_id_is_new_and_the_payload_belongs_to_the_record() {
    let (record, payload) = base(input());
    for id in [BASE_ID, "", "FEDCBA9876543210FEDCBA9876543210", "fedc"] {
        let refusal = hour_grant(&record, &payload, id, FILED).unwrap_err();
        assert_eq!(refusal.field, "grant_id", "{id}");
    }
    let mut other = input();
    other.rows[0].subject.id = "meadow-key".into();
    let (_, other) = base(other);
    let refusal = hour_grant(&record, &other, HOUR_ID, FILED).unwrap_err();
    assert_eq!(refusal.code, "payload_digest_mismatch");
}
