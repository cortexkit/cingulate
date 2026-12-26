//! A card with a pick list in two layers: mail accounts, and the mailboxes in them.

use std::collections::BTreeMap;

use ck_cingulate::{Handler, Stamp};
use serde_json::{json, Value};
use subc_client_rs::HandlerOutcome;
use subc_protocol::scope::ScopeKind;

use crate::support::{answer_routes, worker, Fixture, ANSWERED};

pub const CORPUS: &str = "consent-card-picks-v3";

/// The answer's name, what an app sends, and the labels that the history keeps.
pub const ANSWERS: [(&str, &[&str], &[&str]); 3] = [
    (
        "account-and-junk",
        &["s1", "s4"],
        &[
            "iCloud · all mailboxes except Junk and Trash",
            "iCloud · Junk",
        ],
    ),
    (
        "two-mailboxes",
        &["s3", "s7"],
        &["iCloud · Archive", "Google · Receipts"],
    ),
    // An app that shows the flat list lets a person tick a mailbox beside its account.
    (
        "flat-list",
        &["s1", "s2"],
        &[
            "iCloud · all mailboxes except Junk and Trash",
            "iCloud · Inbox",
        ],
    ),
];

/// The name of a filing that is refused, the option that is changed, the member and its
/// value.
fn refused() -> [(&'static str, usize, &'static str, Value); 6] {
    [
        ("in-nobody", 1, "in", json!("s9")),
        ("in-a-mailbox", 2, "in", json!("s2")),
        ("not-directly-after", 6, "in", json!("s1")),
        ("stays-out-false", 3, "stays_out", json!(false)),
        ("stays-out-of-nothing", 5, "stays_out", json!(true)),
        ("more-of-a-mailbox", 1, "more", json!(2)),
    ]
}

fn filing(card: &str) -> Value {
    json!({"method": "consent.request", "params": {
        "kind": "consent",
        "title": "Let Cedar read mail?",
        "prompt": "Cedar wants to read mail from the accounts and mailboxes that you pick.",
        "options": [
            {"id": "approve", "label": "Allow", "effect": "grant"},
            {"id": "decline", "label": "Don't allow", "effect": "decline"}
        ],
        "default": "decline", "urgency": "normal", "on_expiry": "deny",
        "material_damage": true, "late_execution": "notify_only",
        "target": {"kind": "ability", "label": "Mail"},
        "scope": {"ability": "mail"},
        "dedup_key": format!("mail:{card}"),
        "card_picks": {"sections": [{
            "key": "mail", "kind": "mailbox", "label": "Mail it may read", "item_noun": "mailbox",
            "min": 1, "max": 7,
            "options": [
                {"id": "s1", "label": "iCloud · all mailboxes except Junk and Trash",
                 "name": "iCloud", "detail": "ada@example.com"},
                {"id": "s2", "label": "iCloud · Inbox", "name": "Inbox", "in": "s1"},
                {"id": "s3", "label": "iCloud · Archive", "name": "Archive", "in": "s1"},
                {"id": "s4", "label": "iCloud · Junk", "name": "Junk", "in": "s1", "stays_out": true},
                {"id": "s5", "label": "iCloud · Trash", "name": "Trash", "in": "s1", "stays_out": true},
                {"id": "s6", "label": "Google · all mailboxes", "name": "Google", "detail": "ada@example.org", "more": 120},
                {"id": "s7", "label": "Google · Receipts", "name": "Receipts", "in": "s6"}
            ]
        }]},
        "picks_digest": "mail example 1"
    }})
}

struct Recording {
    handler: Handler,
    files: BTreeMap<String, Vec<u8>>,
}

impl Recording {
    /// Record one call through the real handler with the exact bytes of its reply, or the
    /// code and message of its refusal.
    async fn call(&mut self, route: &Stamp, name: &str, request: &Value) -> Value {
        let request = serde_json::to_vec(request).unwrap();
        let reply = match self.handler.handle_stamped(route, &request).await {
            HandlerOutcome::Response(reply) => reply,
            // Keep only the code and message in these samples; the frame can also have a detail.
            HandlerOutcome::Error { code, message }
            | HandlerOutcome::ErrorWithDetail { code, message, .. } => {
                serde_json::to_vec(&json!({"code": code, "message": message})).unwrap()
            }
            other => panic!("{name}: {other:?}"),
        };
        let value: Value = serde_json::from_slice(&reply).unwrap();
        self.files.insert(format!("{name}-request.json"), request);
        self.files.insert(format!("{name}-reply.json"), reply);
        value["result"].clone()
    }
}

/// Without the README and the checksums.
pub async fn generate() -> Vec<(String, Vec<u8>)> {
    let f = Fixture::open(None).await;
    let requester = worker::stamp("cerebellum", ScopeKind::Head);
    let phone = Stamp::from_bind(&answer_routes::phone_bind());
    let desktop = Stamp::from_bind(&answer_routes::local_bind());
    let mut recording = Recording {
        handler: f.handler.clone(),
        files: BTreeMap::new(),
    };
    for (name, option, member, value) in refused() {
        let mut bad = filing(name);
        bad["params"]["card_picks"]["sections"][0]["options"][option][member] = value;
        let name = format!("refused-{name}");
        recording.call(&requester, &name, &bad).await;
    }
    let mut cards = Vec::new();
    for (card, picked, _) in ANSWERS {
        let name = format!("{card}-filing");
        let filed = recording.call(&requester, &name, &filing(card)).await;
        let id = filed["elicitation_id"].as_str().expect("a filed card");
        cards.push((card, picked, id.to_owned()));
    }
    for (card, picked, id) in cards {
        let get = json!({"method": "consent.get", "params": {"elicitationId": id}});
        for (app, route) in [("phone", &phone), ("desktop", &desktop)] {
            recording
                .call(route, &format!("{card}-{app}-get"), &get)
                .await;
        }
        f.clock.set(ANSWERED);
        let answer = json!({"method": "consent.answer", "params": {
            "elicitationId": id, "choiceId": "approve",
            "selections": {"mail": picked}, "picksDigest": "mail example 1",
        }});
        recording
            .call(&phone, &format!("{card}-phone-answer"), &answer)
            .await;
        let get = json!({"method": "consent.get", "params": {"elicitation_id": id}});
        recording
            .call(&requester, &format!("{card}-requester-get"), &get)
            .await;
    }
    let history = json!({"method": "consent.history", "params": {}});
    recording.call(&phone, "phone-history", &history).await;
    recording.files.into_iter().collect()
}
