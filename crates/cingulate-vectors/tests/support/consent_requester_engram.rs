use ck_cingulate::Stamp;
use serde_json::{json, Value};

use crate::support::stamp;

pub const CORPUS: &str = "consent-requester-engram-v1";
pub const REQUEST: &str = "0123456789abcdef0123456789abcdef";
pub const COMPUTER: &str = "fedcba9876543210fedcba9876543210";
pub const STORE_INSTANCE: &str = "0123456789abcdef0123456789abcdef";

pub fn requester() -> Stamp {
    stamp("reserved:engram")
}

/// The Backup and Restore filing for one named computer joining the backup.
pub fn filing() -> Value {
    json!({
        "kind": "consent",
        "title": "Use your backups on another computer",
        "prompt": "Let Laptop use your backups?",
        "target": {"kind": "computer", "label": "Laptop"},
        "facts": [
            {"label": "Computer", "value": "Laptop"},
            {"label": "What it can read", "value": "Everything in all your backups, from all your computers"},
            {"label": "This computer", "value": "Studio keeps backing up as before"}
        ],
        "options": [
            {
                "id": "allow",
                "label": "Let it use my backups",
                "effect": "grant",
                "detail": "Laptop starts backing up too, and your storage limit then counts for both"
            },
            {"id": "deny", "label": "Don't allow", "effect": "decline"}
        ],
        "default": "deny",
        "urgency": "normal",
        "on_expiry": "deny",
        "late_execution": "execute",
        "material_damage": true,
        "require_presence": true,
        "expires_in_ms": 86400000,
        "no_answer": "Laptop can't use your backups. You can ask again.",
        "scope": {"operation": "backup.join"},
        "dedup_key": REQUEST,
        "binding": {"request": REQUEST, "computer": COMPUTER}
    })
}

/// The private correlation object and subject agent never enter a person's card.
pub fn assert_person_card(card: &Value, id: &str) {
    assert_eq!(card["elicitationId"], id);
    assert_eq!(card["requesterLabel"], "reserved:engram");
    assert_eq!(card["requesterName"], "Backup and Restore");
    assert!(card.get("binding").is_none(), "private binding leaked: {card}");
    assert!(card["subject"].get("agentId").is_none(), "agent leaked: {card}");
    assert!(card["subject"].get("agent_id").is_none(), "agent leaked: {card}");
    assert_eq!(card["target"], filing()["target"]);
    assert_eq!(card["scope"], filing()["scope"]);
    assert_eq!(card["default"], "deny");
    assert_eq!(card["requirePresence"], true);
}

pub fn assert_requester_card(card: &Value, id: &str) {
    assert_eq!(card["elicitation_id"], id);
    assert_eq!(card["requester_label"], "reserved:engram");
    assert_eq!(card["binding"], filing()["binding"]);
    assert!(card["subject"].get("agent_id").is_none(), "agent leaked: {card}");
    assert_eq!(card["target"], filing()["target"]);
    assert_eq!(card["scope"], filing()["scope"]);
}
