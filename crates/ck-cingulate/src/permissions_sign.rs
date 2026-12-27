//! Rows of the Permissions page that a person's signature can change: a permission
//! that waits for "Verify it's you" on this computer, and a denial that counts on
//! all computers of the person.
//!
//! An older app would show the first as a permission in force, and would read a
//! `grant_id` from the second that isn't there. So both have a form of their own
//! for apps that declare the feature.

use std::collections::BTreeSet;

use cortexkit_fleet_records::Computers;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::permissions_fleet::{lower_hex, sorted_machine_ids, Fleet};

pub(super) const CAPABILITY: &str = "permissions-sign/v1";
pub(super) const LINE_CAPABILITY: &str = "permissions-sign-line/v1";
pub(super) const FEATURE: &str = "permissions-sign";
/// The query that builds what a person signs to confirm or to allow again.
pub(super) const PREPARE: &str = "permissions.prepare";
const WAITING: &str = "waiting";
const NEEDS_CHECK: &str = "needs_check";

/// The `fleet` member of a denial that counts on several computers. It has a
/// `deny_id` in the place of `grant_id`, so that no denial can be named in the
/// removal of a permission.
#[derive(Clone, Debug, Deserialize)]
pub(super) struct SharedDeny {
    pub deny_id: String,
    pub record_digest: String,
    pub row_key: String,
    pub computers: Computers,
}

impl SharedDeny {
    /// The shared denial of a row, or `None` for every other row.
    pub(super) fn from_row(row: &Value) -> Option<Self> {
        let deny: Self = serde_json::from_value(row.get("fleet")?.clone()).ok()?;
        (row["effect"] == "deny" && row["fleet"].get("grant_id").is_none() && deny.valid())
            .then_some(deny)
    }

    fn valid(&self) -> bool {
        lower_hex(&self.deny_id, 32)
            && lower_hex(&self.record_digest, 64)
            && valid_deny_row_key(&self.row_key)
            && match &self.computers {
                Computers::Listed(ids) => sorted_machine_ids(ids),
                Computers::Fleet => true,
            }
    }
}

/// The key of a denial's row has the parts of a permission's key, except that its
/// holder is an agent, a project or `every_agent`.
fn valid_deny_row_key(key: &str) -> bool {
    match key.split_once('|') {
        // The library checks keys of permissions, which have no such holder.
        Some(("every_agent", rest)) => cingulate_grant::valid_row_key(&format!("computer|{rest}")),
        Some((holder, _)) => {
            (holder.starts_with("agent:") || holder.starts_with("project:"))
                && cingulate_grant::valid_row_key(key)
        }
        None => false,
    }
}

/// Whether a row is a denial on several computers, which only a lift can end. It
/// answers for rows whose `fleet` member was checked, also once the computers'
/// states stand there.
pub(super) fn is_shared_deny(row: &Value) -> bool {
    row["fleet"].get("deny_id").is_some()
}

/// Whether a listed permission waits for "Verify it's you" and so doesn't count on
/// this computer.
pub(super) fn waits_for_check(row: &Value) -> bool {
    row[WAITING]["reason"] == NEEDS_CHECK
}

/// What the check of a row's `waiting` member found.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Waiting {
    /// There is none, or it could be served as the module wrote it.
    Fine,
    /// Something in it was removed.
    Cleaned,
    /// The row can't be shown. Without the member it would look like a permission
    /// in force.
    Unreadable,
}

/// Check the `waiting` member of a row whose `fleet` member was checked before.
pub(super) fn sanitize_waiting(row: &mut Value) -> Waiting {
    let Some(waiting) = row.get(WAITING) else {
        return Waiting::Fine;
    };
    let clean = json!({"reason":NEEDS_CHECK});
    if row.get("effect").is_some() {
        // Only permissions wait. The denial stays on the page, because it counts.
        remove(row, WAITING);
        return Waiting::Cleaned;
    }
    if waiting["reason"] != NEEDS_CHECK || Fleet::from_row(row).is_none() {
        return Waiting::Unreadable;
    }
    if *waiting == clean {
        return Waiting::Fine;
    }
    row[WAITING] = clean;
    Waiting::Cleaned
}

/// Take from a snapshot of a removed permission that it waited: there is nothing
/// left to confirm here.
pub(super) fn forget_waiting(row: &mut Value) {
    remove(row, WAITING);
}

fn remove(row: &mut Value, member: &str) {
    row.as_object_mut().map(|fields| fields.remove(member));
}

/// Make the rows of one module what an app may see.
pub(super) fn project(rows: &mut Vec<Value>, signs: bool) {
    if !signs {
        rows.retain(|row| row.get(WAITING).is_none());
        for row in rows.iter_mut().filter(|row| is_shared_deny(row)) {
            remove(row, "fleet");
            remove(row, "fleet_status_unavailable");
        }
    }
    let ids: BTreeSet<String> = rows
        .iter()
        .filter_map(|row| row["id"].as_str().map(str::to_owned))
        .collect();
    for fields in rows.iter_mut().filter_map(Value::as_object_mut) {
        // An app leads from here to the row that stops the permission.
        if !fields.get("stopped_by").is_none_or(|id| named(id, &ids)) {
            let denial = fields.remove("stopped_by");
            // The denial can count without being in this list. The permission must not
            // look as if it counted then.
            if denial.is_some_and(|id| id.is_string()) && !fields.contains_key("problem") {
                fields.insert("problem".into(), stopped());
                crate::permissions::row_words::written(fields, "problem", "stopped_by_a_denial");
            }
        }
    }
}

fn stopped() -> Value {
    json!({"reason":"stopped","text":"Has no effect now: a \"Don't allow\" stops it."})
}

fn named(id: &Value, ids: &BTreeSet<String>) -> bool {
    id.as_str().is_some_and(|id| ids.contains(id))
}

/// The `fleet` member of a shared denial with what the computers report, or
/// without if nothing is known. A denial on every computer of the person keeps
/// `"fleet"` there, and `states` names the computers that are known now.
pub(super) fn joined(deny: &SharedDeny, computers: Option<Vec<Value>>) -> Value {
    let mut fleet = json!({
        "deny_id":deny.deny_id,"record_digest":deny.record_digest,"row_key":deny.row_key,
        "computers":deny.computers,
    });
    if let Some(computers) = computers {
        let member = match deny.computers {
            Computers::Listed(_) => "computers",
            Computers::Fleet => "states",
        };
        fleet[member] = json!(computers);
    }
    fleet
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "agent:agent-cedar|connection:mail|email:exact:press@example.com";

    fn readable(row: &Value) -> bool {
        SharedDeny::from_row(row).is_some()
    }

    fn permission() -> Value {
        json!({"id":"p","fleet":{"grant_id":"a".repeat(32),"record_digest":"b".repeat(64),
            "row_key":KEY,"computers":["1".repeat(32)]}})
    }

    fn deny() -> Value {
        json!({"id":"d","effect":"deny","fleet":{"deny_id":"a".repeat(32),
            "record_digest":"b".repeat(64),"row_key":KEY,"computers":"fleet"}})
    }

    #[test]
    fn a_waiting_permission_keeps_only_what_an_app_can_read() {
        let waiting = |value: Value| {
            let mut row = permission();
            row["waiting"] = value;
            let found = sanitize_waiting(&mut row);
            (found, row["waiting"].clone())
        };
        let clean = json!({"reason":"needs_check"});
        assert_eq!(waiting(clean.clone()), (Waiting::Fine, clean.clone()));
        assert_eq!(
            waiting(json!({"reason":"needs_check","until":5})),
            (Waiting::Cleaned, clean.clone())
        );
        for other in [
            json!({"reason":"needs_update"}),
            json!({}),
            json!("needs_check"),
            Value::Null,
        ] {
            assert_eq!(waiting(other).0, Waiting::Unreadable);
        }
        let mut local = json!({"id":"p","waiting":clean});
        assert_eq!(sanitize_waiting(&mut local), Waiting::Unreadable);
        let mut denied = deny();
        denied["waiting"] = clean;
        assert_eq!(sanitize_waiting(&mut denied), Waiting::Cleaned);
        assert_eq!(denied, deny());
        let mut plain = permission();
        assert_eq!(sanitize_waiting(&mut plain), Waiting::Fine);
        assert_eq!(plain, permission());
    }

    #[test]
    fn a_shared_denial_has_an_id_of_its_own_and_a_key_that_a_denial_can_have() {
        assert!(readable(&deny()));
        for key in [
            "every_agent|connection:mail|*",
            "project:/Users/example/app|connection:mail|*",
        ] {
            let mut row = deny();
            row["fleet"]["row_key"] = json!(key);
            assert!(readable(&row), "{key}");
        }
        for (member, value) in [
            ("row_key", json!("computer|connection:mail|*")),
            ("row_key", json!("package:mail|connection:mail|*")),
            ("row_key", json!("every_agent")),
            ("deny_id", json!("A".repeat(32))),
            ("record_digest", json!("b")),
            ("computers", json!("some")),
            ("computers", json!([])),
            ("computers", json!(["2".repeat(32), "1".repeat(32)])),
            ("grant_id", json!("a".repeat(32))),
        ] {
            let mut row = deny();
            row["fleet"][member] = value.clone();
            assert!(!readable(&row), "{member}: {value}");
        }
        let mut allows = deny();
        allows["effect"] = json!("allow");
        assert!(!readable(&allows));
        assert!(!readable(&permission()));
    }

    #[test]
    fn a_shared_denial_accepts_a_windows_project_row_key_with_colon_and_backslashes() {
        for key in [
            r"project:C:\Users\zoe\demo|connection:mail|*",
            r"project:C:\|connection:mail|*",
            r"project:\\server\share\demo|connection:mail|*",
        ] {
            let mut row = deny();
            row["fleet"]["row_key"] = json!(key);
            assert!(readable(&row), "{key}");
        }
        for key in [
            r"project:c:\Users\zoe\demo|connection:mail|*",
            "project:C:/Users/zoe/demo|connection:mail|*",
            r"project:C:\a\..\b|connection:mail|*",
        ] {
            let mut row = deny();
            row["fleet"]["row_key"] = json!(key);
            assert!(!readable(&row), "{key}");
        }
    }
}
