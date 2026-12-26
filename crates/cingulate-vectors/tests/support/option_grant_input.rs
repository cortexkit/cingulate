//! Filings of ordinary cards with signed permissions, for tests and samples.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_grant::{
    Action, Decision, Effect, GrantInput, GrantPayload, Holder, RowInput, Subject, SubjectKind,
};
use cortexkit_fleet_records::{Computers, Grant, Record};
use serde_json::{json, Value};

pub const STUDIO: &str = "10000000000000000000000000000000";
pub const LAPTOP: &str = "20000000000000000000000000000000";
pub const PACKAGE: &str = "@example/plugin-gmail";
pub const DELIVERY_MS: i64 = 600_000;

pub fn grant_id(n: u8) -> String {
    format!("{n:02x}").repeat(16)
}

pub fn agent(name: &str) -> Holder {
    Holder::Agent {
        agent_id: format!("agent-{name}"),
        workers: None,
    }
}

pub fn row(holder: Holder, subject: &str, action: &str) -> RowInput {
    RowInput {
        holder,
        subject: Subject {
            kind: SubjectKind::Package,
            id: subject.into(),
            destination: None,
        },
        resource: None,
        actions: vec![Action {
            id: action.into(),
            definition_digest: "34".repeat(32),
            label: "Send an email".into(),
            effect: Effect::Send,
        }],
        groups: vec![],
        methods: None,
    }
}

/// An unsigned permission as a filer writes it: one for Cedar, unless changed.
pub struct Permission {
    pub id: u8,
    pub record_issuer: &'static str,
    pub payload_issuer: &'static str,
    pub decision: Decision,
    pub rows: Vec<RowInput>,
    pub issued_at_ms: i64,
    pub deliver_until_ms: i64,
    pub expires_at_ms: Option<i64>,
    pub replaces: Vec<String>,
}

impl Permission {
    pub fn new(id: u8, issuer: &'static str, now_ms: i64) -> Self {
        Self {
            id,
            record_issuer: issuer,
            payload_issuer: issuer,
            decision: Decision::Use,
            rows: vec![row(agent("cedar"), PACKAGE, "send:anna@example.com")],
            issued_at_ms: now_ms,
            deliver_until_ms: now_ms + DELIVERY_MS,
            expires_at_ms: None,
            replaces: vec![],
        }
    }

    pub fn filed(self) -> Value {
        self.filed_for(vec![STUDIO.to_owned(), LAPTOP.to_owned()])
    }

    pub fn filed_for(self, computers: Vec<String>) -> Value {
        let payload = GrantPayload::encode(
            GrantInput {
                grant_id: grant_id(self.id),
                issuer: self.payload_issuer.into(),
                decision: self.decision,
                rows: self.rows,
                computers: computers.clone(),
                expires_at_ms: self.expires_at_ms,
                replaces: self.replaces,
            },
            self.issued_at_ms,
        )
        .unwrap();
        let record = Record::Grant(Grant {
            id: grant_id(self.id),
            fleet_id: "12".repeat(16),
            issuer: self.record_issuer.into(),
            computers: Computers::Listed(computers),
            payload_digest: payload.payload_digest(),
            issued_at_ms: self.issued_at_ms as u64,
            deliver_until_ms: self.deliver_until_ms as u64,
        });
        json!({
            "record_b64url": URL_SAFE_NO_PAD.encode(record.canonical_bytes().unwrap()),
            "payload_b64url": URL_SAFE_NO_PAD.encode(payload.canonical_bytes()),
        })
    }
}

pub fn holder(name: &str) -> Value {
    json!({"holder": {"kind": "agent", "agent_id": format!("agent-{name}")}})
}

/// "Which Fonsos may use …?" for Cedar, Marble and Birch, with one permission.
pub fn section(key: &str, id: u8, issuer: &str, now_ms: i64) -> Value {
    json!({
        "key": key, "kind": "agents", "label": format!("Which Fonsos may use {key}?"),
        "min": 0, "max": 3, "provider_module": "plexus",
        "options": [
            {"id": "cedar", "label": "Cedar"},
            {"id": "marble", "label": "Marble"},
            {"id": "birch", "label": "Birch"},
        ],
        "grant": {
            "issuer": issuer, "fleet_id": "12".repeat(16), "computers": [STUDIO, LAPTOP],
            "issued_at_ms": now_ms, "deliver_until_ms": now_ms + DELIVERY_MS, "expires_at_ms": null,
            "access": [{
                "subject": {"kind": "package", "id": format!("@example/plugin-{key}")},
                "actions": [{"id": "read", "definition_digest": "56".repeat(32),
                    "label": "Read", "effect": "read"}],
            }],
            "records": [{"grant_id": grant_id(id), "holders": {
                "cedar": holder("cedar"), "marble": holder("marble"), "birch": holder("birch"),
            }}],
        },
    })
}

/// A card that asks whether an email may be sent, once or always.
pub fn email_card(grant: Value) -> Value {
    json!({
        "kind": "consent", "title": "Send an email", "prompt": "Cedar wants to send an email with Gmail.",
        "options": [
            {"id": "send", "label": "Send", "effect": "grant"},
            {"id": "always_exact", "label": "Always allow emails to anna@example.com", "effect": "grant",
             "local_label": "Always allow emails to anna@example.com on this computer", "grant": grant},
            {"id": "decline", "label": "Don't send", "effect": "decline"},
        ],
        "default": "decline", "on_expiry": "deny", "urgency": "normal", "material_damage": false,
        "late_execution": "notify_only", "scope": {"operation": "gmail.send"},
        "target": {"kind": "app", "label": "Gmail"},
    })
}

/// A card that asks which Fonsos may use what is being installed.
pub fn install_card(sections: Vec<Value>) -> Value {
    json!({
        "kind": "consent", "title": "Install Gmail", "prompt": "Install Gmail and choose who may use it.",
        "options": [
            {"id": "install", "label": "Install", "effect": "grant"},
            {"id": "decline", "label": "Don't install", "effect": "decline"},
        ],
        "card_picks": {"sections": sections}, "picks_digest": "picks-1",
        "default": "decline", "on_expiry": "deny", "urgency": "normal", "material_damage": false,
        "late_execution": "notify_only", "scope": {"operation": "install"},
        "target": {"kind": "package", "label": "Gmail"},
    })
}
