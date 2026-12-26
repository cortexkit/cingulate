//! Entries for what a person did apart from answering a card. They stand in the
//! same list, so nobody has to look in two places.
use rusqlite::Connection;
use serde_json::{json, Value};

use super::{
    insert, line,
    phrase::{thing, Phrase, Summary},
    sentence, summary, write, AnsweredBy, Choice, Entry, EntrySubject, Pair, Row,
};
use crate::{ConsentStore, Result};

/// The device a person used, and whether they passed "Verify it's you".
#[derive(Debug, Clone, Copy, Default)]
pub struct HistoryPerson<'a> {
    pub surface: Option<&'a str>,
    pub device: Option<&'a str>,
    pub verified: bool,
}

impl HistoryPerson<'_> {
    pub(super) fn answered_by(&self) -> AnsweredBy {
        AnsweredBy {
            kind: "person",
            agent_id: None,
            surface: self.surface.map(line),
            device: self.device.map(line),
            verified: self.verified,
        }
    }
}

/// A standing permission that a person removed.
#[derive(Debug, Clone, Copy)]
pub struct RemovedPermission<'a> {
    pub summary: &'a str,
    /// The permission as the module listed it, if it could be read.
    pub row: Option<&'a Value>,
    /// The name of the module that kept it.
    pub module: &'a str,
    pub module_id: &'a str,
    pub all_computers: bool,
}

impl RemovedPermission<'_> {
    /// An installed module chooses its own label. Both the confirmation and the
    /// history need the id too, even when two modules choose the same name.
    pub fn installed_module_name(id: Option<String>, label: Option<String>) -> Option<String> {
        match (id, label) {
            (Some(id), Some(label)) if label != id => Some(format!("{label} ({id})")),
            (Some(id), _) => Some(id),
            (None, label) => label,
        }
    }
}

impl ConsentStore {
    pub fn record_removed_permission(
        &self,
        removed: RemovedPermission<'_>,
        by: HistoryPerson<'_>,
        now_ms: i64,
    ) -> Result<()> {
        let (choice, place) = if removed.all_computers {
            ("all_computers", "All computers")
        } else {
            ("this_computer", "This computer")
        };
        let bare = Entry {
            v: 1,
            kind: "permission_removed".into(),
            summary: Summary::new(
                summary::short(removed.summary),
                Phrase::new("permission_removed"),
            ),
            choice: Choice {
                id: choice.into(),
                label: Some("Removed".into()),
                effect: Some("remove".into()),
                ..Choice::default()
            },
            answered_by: by.answered_by(),
            ..Entry::default()
        };
        let text = |member: &str| removed.row?.get(member)?.as_str().map(str::trim);
        let details = [
            ("About", "about", text("subject_label"), None),
            ("Permission", "permission", text("scope_label"), None),
            (
                "Kept by",
                "kept_by",
                Some(removed.module),
                Some(Phrase::with(
                    "module",
                    json!({"module": thing(removed.module_id, Some(removed.module))}),
                )),
            ),
            (
                "Removed on",
                "removed_on",
                Some(place),
                Some(Phrase::new(choice)),
            ),
        ];
        let full = Entry {
            subject: removed.row.and_then(holder),
            details: details
                .into_iter()
                .filter_map(|(label, code, value, phrase)| {
                    let mut pair = Pair::labeled(
                        label,
                        code,
                        sentence(value.filter(|value| !value.is_empty())?),
                    );
                    pair.phrases.p.extend(phrase);
                    Some(pair)
                })
                .collect(),
            ..bare.clone()
        };
        let agent_id = full.subject.as_ref().and_then(|who| who.agent_id.clone());
        self.transaction(|tx| {
            let id = own_id(tx, "rm", now_ms)?;
            let row = Row {
                answered_at_ms: now_ms,
                agent_id,
                by_person: true,
                entry_json: write(&id, Some(full), bare),
                about: Vec::new(),
            };
            insert(tx, &id, Some(row))
        })
    }
}

/// The id of an entry that no card or request belongs to. The position in the list
/// tells two entries of the same millisecond apart, and the time keeps an id from
/// coming back after an older copy of the store was restored.
pub(super) fn own_id(conn: &Connection, prefix: &str, now_ms: i64) -> Result<String> {
    let next: i64 = conn.query_row(
        "SELECT 1+COALESCE((SELECT seq FROM sqlite_sequence WHERE name='answer_history'),0)",
        [],
        |row| row.get(0),
    )?;
    Ok(format!("{prefix}_{now_ms}_{next}"))
}

/// Who had the permission: a Fonso by its id, anybody else by the label that the
/// Permissions page shows.
fn holder(row: &Value) -> Option<EntrySubject> {
    let holder = &row["holder"];
    let text = |value: &Value| {
        let text = value.as_str()?.trim();
        (!text.is_empty()).then(|| line(text))
    };
    let kind = holder["kind"].as_str().unwrap_or_default();
    let agent_id = match kind {
        "agent" | "worker" => text(&holder["agent_id"]).or_else(|| text(&row["agent_id"])),
        _ => None,
    };
    let project = text(&holder["project_root"]).and_then(|root| {
        let last = root
            .trim_end_matches(['/', '\\'])
            .rsplit(['/', '\\'])
            .next();
        last.map(str::to_owned)
    });
    let label = text(&holder["label"]);
    let label = if kind == "installed_module" {
        RemovedPermission::installed_module_name(text(&holder["module_id"]), label)
    } else {
        label
    }
    .or_else(|| agent_id.clone())
    .or_else(|| match kind {
        "project" => project.as_ref().map(|name| format!("Everyone in {name}")),
        "operator" => Some("You".into()),
        "module" => text(&holder["module_id"]),
        "enrolled" => text(&holder["name"]),
        "flow" => text(&holder["flow_id"]),
        _ => None,
    })?;
    Some(EntrySubject {
        head_agent_id: agent_id.clone(),
        agent_id,
        label,
        via_worker: kind == "worker",
        project: project.filter(|_| kind == "project"),
        ..EntrySubject::default()
    })
}
