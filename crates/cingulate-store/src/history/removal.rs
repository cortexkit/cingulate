//! Entries for what a person did apart from answering a card. They stand in the
//! same list, so nobody has to look in two places.
use rusqlite::Connection;
use serde_json::{json, Value};

use super::{
    insert, known, line,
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

/// One press reported by the module that ended the permissions.
pub struct RemovalReport<'a> {
    pub id: &'a str,
    pub pressed: &'a str,
    pub rows: &'a [&'a Value],
    pub more: u64,
}

/// The part of the details that can be dropped, apart from the place and module.
#[derive(Debug, Clone, Copy)]
pub(super) struct Rows {
    start: usize,
    len: usize,
    more: u64,
}

impl Rows {
    pub(super) fn without(self, details: &mut Vec<Pair>, drop: usize) {
        let drop = drop.min(self.len);
        let end = self.start + self.len;
        details.splice(
            end - drop..end + usize::from(self.more != 0),
            more_line(self.more + drop as u64),
        );
    }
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
        self.write_removal(removed, None, by, now_ms)
    }

    pub fn record_removal_report(
        &self,
        removed: RemovedPermission<'_>,
        report: RemovalReport<'_>,
        by: HistoryPerson<'_>,
        removed_at_ms: i64,
    ) -> Result<()> {
        self.write_removal(removed, Some(report), by, removed_at_ms)
    }

    fn write_removal(
        &self,
        removed: RemovedPermission<'_>,
        report: Option<RemovalReport<'_>>,
        by: HistoryPerson<'_>,
        answered_at_ms: i64,
    ) -> Result<()> {
        let (choice, place) = if removed.all_computers {
            ("all_computers", "All computers")
        } else {
            ("this_computer", "This computer")
        };
        let words = Words::of(removed.row);
        let mut bare = Entry {
            v: 1,
            kind: "permission_removed".into(),
            summary: Summary::new(
                summary::short(removed.summary),
                words.summary(removed.row, None),
            ),
            choice: Choice {
                id: choice.into(),
                label: Some(words.done.into()),
                effect: Some("remove".into()),
                ..Choice::default()
            },
            was: removed.row.and_then(|row| match row.get("effect") {
                None => Some("allow"),
                Some(effect) => (effect == "deny").then_some("deny"),
            }),
            answered_by: by.answered_by(),
            ..Entry::default()
        };
        let text = |member: &str| removed.row?.get(member)?.as_str().map(str::trim);
        let single = [
            ("About", "about", text("subject_label"), None),
            ("Permission", "permission", text("scope_label"), None),
        ];
        let kept_and_place = [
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
                words.on.0,
                words.on.1,
                Some(place),
                Some(Phrase::new(choice)),
            ),
        ];
        let mut about = Vec::new();
        let mut details = Vec::new();
        let (subject, removal_rows) = if let Some(report) = &report {
            details.extend(pressed_line(report.pressed, &words));
            let first = report.rows.first().and_then(|row| reported_holder(row));
            let rest = report.rows.len().saturating_sub(1) as u64 + report.more;
            if rest == 0 {
                details.extend(single.into_iter().filter_map(detail));
                (first, None)
            } else {
                let subject = first.filter(|first| {
                    first.agent_id.is_some()
                        && report.rows.iter().all(|row| {
                            reported_holder(row).and_then(|who| who.agent_id) == first.agent_id
                        })
                });
                if subject.is_none() {
                    for row in report.rows {
                        if let Some(id) =
                            reported_holder(row).and_then(|who| known(who.agent_id.as_deref()?))
                        {
                            if !about.contains(&id) {
                                about.push(id);
                            }
                        }
                    }
                }
                let start = details.len();
                details.extend(report.rows.iter().map(|row| permission_line(row)));
                details.extend(more_line(report.more));
                // The count follows the text of the first one, so a full stop at its end goes.
                bare.summary = Summary::new(
                    summary::short_with_suffix(
                        without_stop(removed.summary),
                        &format!(", and {rest} more"),
                    ),
                    words.summary(removed.row, Some(rest)),
                );
                (
                    subject,
                    Some(Rows {
                        start,
                        len: report.rows.len(),
                        more: report.more,
                    }),
                )
            }
        } else {
            details.extend(single.into_iter().filter_map(detail));
            (removed.row.and_then(holder), None)
        };
        details.extend(kept_and_place.into_iter().filter_map(detail));
        let full = Entry {
            subject,
            details,
            removal_rows,
            ..bare.clone()
        };
        let agent_id = full.subject.as_ref().and_then(|who| who.agent_id.clone());
        self.transaction(|tx| {
            let id = if let Some(report) = report {
                // The report id cannot contain the colon that separates it from the module.
                let id = format!("rm_report_{}:{}", removed.module_id, report.id);
                let exists = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM answer_history WHERE elicitation_id=?1)",
                    [&id],
                    |row| row.get::<_, bool>(0),
                )?;
                if exists {
                    return Ok(());
                }
                id
            } else {
                own_id(tx, "rm", answered_at_ms)?
            };
            let row = Row {
                answered_at_ms,
                agent_id,
                by_person: true,
                entry_json: write(&id, Some(full), bare),
                about,
            };
            insert(tx, &id, Some(row))
        })
    }
}

fn detail(
    (label, code, value, phrase): (&'static str, &'static str, Option<&str>, Option<Phrase>),
) -> Option<Pair> {
    let mut pair = Pair::labeled(
        label,
        code,
        sentence(value.filter(|value| !value.is_empty())?),
    );
    pair.phrases.p.extend(phrase);
    Some(pair)
}

/// A permission is revoked. A "Don't allow" is a rule of the person's own, and removed.
struct Words {
    done: &'static str,
    summary: &'static str,
    on: (&'static str, &'static str),
    with: (&'static str, &'static str),
}

impl Words {
    fn of(row: Option<&Value>) -> Self {
        if row.is_some_and(|row| row["effect"] == "deny") {
            Self {
                done: "Removed",
                summary: "denial_removed",
                on: ("Removed on", "removed_on"),
                with: ("Removed with", "removed_with"),
            }
        } else {
            Self {
                done: "Revoked",
                summary: "permission_revoked",
                on: ("Revoked on", "revoked_on"),
                with: ("Revoked with", "revoked_with"),
            }
        }
    }

    /// `more`: how many ended together with this one.
    fn summary(&self, row: Option<&Value>, more: Option<u64>) -> Phrase {
        let label = row.and_then(|row| row["scope_label"].as_str());
        let mut values = json!({});
        if let Some(label) = label.map(str::trim).filter(|label| !label.is_empty()) {
            values["label"] = json!(label);
        }
        if let Some(more) = more {
            values["label"] = json!(without_stop(label.unwrap_or_default()));
            values["more"] = json!(more);
        }
        match values.as_object().is_some_and(|values| values.is_empty()) {
            true => Phrase::new(self.summary),
            false => Phrase::with(self.summary, values),
        }
    }
}

fn without_stop(text: &str) -> &str {
    text.trim().trim_end_matches('.')
}

fn pressed_line(pressed: &str, words: &Words) -> Option<Pair> {
    let (text, code) = match pressed {
        "plugin_off" => ("Switching the plugin off", "by_plugin_off"),
        "server_removed" => ("Removing the tool server", "by_server"),
        "server_change_accepted" => ("Accepting a change to the tool server", "by_server_change"),
        "ability_off" => ("Switching the ability off", "by_ability_off"),
        "ability_reduced" => (
            "Keeping fewer choices for the ability",
            "by_ability_reduced",
        ),
        "command_line" => ("Using the command line", "by_command_line"),
        _ => return None,
    };
    Some(Pair::labeled(words.with.0, words.with.1, text).with_value(Phrase::new(code)))
}

fn permission_line(row: &Value) -> Pair {
    let text = row["scope_label"].as_str().unwrap_or_default().trim();
    let (label, code) = if row["effect"] == "deny" {
        ("Don't allow", "do_not_allow_rule")
    } else {
        ("Permission", "permission")
    };
    Pair::labeled(label, code, sentence(text))
}

fn more_line(count: u64) -> Option<Pair> {
    (count != 0).then(|| {
        Pair::labeled("Permission", "permission", format!("and {count} more"))
            .with_value(Phrase::with("and_more", json!({"count": count})))
    })
}

fn reported_holder(row: &Value) -> Option<EntrySubject> {
    match row["holder"]["kind"].as_str()? {
        "agent" | "worker" | "project" | "operator" | "module" | "installed_module"
        | "enrolled" | "flow" | "federated" => holder(row),
        _ => None,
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
