use cingulate_grant::{
    Action, Decision, Effect, GrantInput, GrantPayload, Holder, RowInput, Subject, SubjectKind,
};
use cortexkit_fleet_records::{Computers, Grant};
use serde_json::{json, Value};

pub const NOW: u64 = 1_800_000_000_000;
pub const DELIVERY: u64 = NOW + 600_000;
pub const LOCAL: &str = "10000000000000000000000000000000";
pub const PAIRED: &str = "20000000000000000000000000000000";
pub const GRANT_ID: &str = "abcdef01000000000000000000000000";

pub fn approved_statement() -> (Grant, GrantPayload) {
    statement("plexus", DELIVERY)
}

pub fn statement(issuer: &str, delivery: u64) -> (Grant, GrantPayload) {
    let computers = vec![LOCAL.into(), PAIRED.into()];
    let issued_at_ms = NOW - 1_000;
    let payload = GrantPayload::encode(
        GrantInput {
            grant_id: GRANT_ID.into(),
            issuer: issuer.into(),
            decision: Decision::Use,
            rows: vec![RowInput {
                holder: Holder::Agent {
                    agent_id: "agent-example".into(),
                    workers: None,
                },
                subject: Subject {
                    kind: SubjectKind::Connection,
                    destination: None,
                    id: "connection:notes".into(),
                },
                resource: None,
                actions: vec![Action {
                    id: "notes.list".into(),
                    definition_digest: "34".repeat(32),
                    label: "List notes".into(),
                    effect: Effect::Read,
                }],
                groups: vec![],
                methods: None,
            }],
            computers: computers.clone(),
            expires_at_ms: None,
            replaces: vec![],
        },
        issued_at_ms as i64,
    )
    .unwrap();
    (
        Grant {
            id: GRANT_ID.into(),
            fleet_id: "12".repeat(16),
            issuer: LOCAL.into(),
            computers: Computers::Listed(computers),
            payload_digest: payload.payload_digest(),
            issued_at_ms,
            deliver_until_ms: delivery,
        },
        payload,
    )
}

pub fn computers_read() -> Value {
    json!({
        "method": "callosum.computers_read", "params": {"machine_ids":[LOCAL, PAIRED]},
        "reply": {
            "self":{"machine_id":LOCAL,"fingerprint":"78".repeat(32),"name":"Study computer"},
            "computers":[{"machine_id":PAIRED,"fingerprint":"90".repeat(32),"name":"Travel computer"}]
        }
    })
}
