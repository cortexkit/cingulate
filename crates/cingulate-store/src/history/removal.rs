//! Entries for what a person did apart from answering a card. They stand in the
//! same list, so nobody has to look in two places.
use std::collections::BTreeSet;

use rusqlite::Connection;
use serde_json::{json, Value};

use super::{
    insert, known, line,
    phrase::{thing, Phrase},
    sentence, summary, write, AnsweredBy, Choice, Entry, EntrySubject, Pair, Row,
};
use crate::{ConsentStore, Result};

/// Where a person acted, and whether they passed "Verify it's you".
#[derive(Debug, Clone, Copy, Default)]
pub struct HistoryPerson<'a> {
    pub surface: Option<&'a str>,
    pub device: Option<&'a str>,
    pub place: Option<&'a str>,
    pub verified: bool,
}

impl HistoryPerson<'_> {
    pub(super) fn answered_by(&self) -> AnsweredBy {
        AnsweredBy {
            kind: "person",
            agent_id: None,
            surface: self.surface.map(line),
            device: self.device.map(line),
            place: self
                .place
                .filter(|place| {
                    self.surface.is_none()
                        && self.device.is_none()
                        && matches!(*place, "this_computer" | "paired_computer" | "phone")
                })
                .map(str::to_owned),
            verified: self.verified,
        }
    }
}

/// A standing permission or rule that a person changed.
#[derive(Debug, Clone, Copy)]
pub struct HistoryPermission<'a> {
    /// What could not be identified in the module's listing, if anything.
    pub exception: Option<&'a str>,
    /// The permission as the module listed it, if it could be read.
    pub row: Option<&'a Value>,
    /// The name of the module that kept it.
    pub module: &'a str,
    pub module_id: &'a str,
    pub all_computers: bool,
}

/// One press reported by the module that kept the permissions.
pub struct PermissionReport<'a> {
    pub id: &'a str,
    pub pressed: &'a str,
    pub rows: &'a [&'a Value],
    pub more: u64,
}

enum Group<'a> {
    Revoke(&'a [&'a Value]),
    Report(PermissionReport<'a>),
}

#[derive(Clone, Copy)]
enum Change {
    Removed,
    Given { limited: bool },
}

/// The part of the details that can be dropped, apart from the place and module.
#[derive(Debug, Clone, Copy)]
pub(super) struct Rows {
    start: usize,
    len: usize,
    more: u64,
    count_label: (&'static str, &'static str),
}

impl Rows {
    pub(super) fn without(self, details: &mut Vec<Pair>, drop: usize) {
        let drop = drop.min(self.len);
        let end = self.start + self.len;
        details.splice(
            end - drop..end + usize::from(self.more != 0),
            more_line(self.more + drop as u64, self.count_label),
        );
    }
}

impl HistoryPermission<'_> {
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
        removed: HistoryPermission<'_>,
        by: HistoryPerson<'_>,
        now_ms: i64,
    ) -> Result<()> {
        self.write_permission_change(removed, None, by, now_ms, Change::Removed)
    }

    pub fn record_removal_report(
        &self,
        removed: HistoryPermission<'_>,
        report: PermissionReport<'_>,
        by: HistoryPerson<'_>,
        removed_at_ms: i64,
    ) -> Result<()> {
        self.write_permission_change(
            removed,
            Some(Group::Report(report)),
            by,
            removed_at_ms,
            Change::Removed,
        )
    }

    pub fn record_given_report(
        &self,
        permission: HistoryPermission<'_>,
        report: PermissionReport<'_>,
        by: HistoryPerson<'_>,
        given_at_ms: i64,
        limited: bool,
    ) -> Result<()> {
        self.write_permission_change(
            permission,
            Some(Group::Report(report)),
            by,
            given_at_ms,
            Change::Given { limited },
        )
    }

    /// Record the rows ended by one revoke, with the pressed row first.
    pub fn record_grouped_revoke(
        &self,
        removed: HistoryPermission<'_>,
        rows: &[&Value],
        by: HistoryPerson<'_>,
        now_ms: i64,
    ) -> Result<()> {
        self.write_permission_change(
            removed,
            Some(Group::Revoke(rows)),
            by,
            now_ms,
            Change::Removed,
        )
    }

    fn write_permission_change(
        &self,
        permission: HistoryPermission<'_>,
        group: Option<Group<'_>>,
        by: HistoryPerson<'_>,
        answered_at_ms: i64,
        change: Change,
    ) -> Result<()> {
        let (scope, place) = if permission.all_computers {
            ("all_computers", "All computers")
        } else {
            ("this_computer", "This computer")
        };
        let denial = permission.row.is_some_and(|row| row["effect"] == "deny");
        let words = Words::of(change, denial);
        let (kind, choice, was, id_prefix) = match change {
            Change::Removed => (
                "permission_removed",
                Choice {
                    id: scope.into(),
                    label: Some(if denial { "Removed" } else { "Revoked" }.into()),
                    effect: Some("remove".into()),
                    ..Choice::default()
                },
                permission.row.and_then(|row| match row.get("effect") {
                    None => Some("allow"),
                    Some(effect) => (effect == "deny").then_some("deny"),
                }),
                "rm_report_",
            ),
            Change::Given { limited } => (
                if denial {
                    "denial_given"
                } else {
                    "permission_given"
                },
                Choice {
                    id: if denial { "deny" } else { "allow" }.into(),
                    effect: Some(if denial { "decline" } else { "grant" }.into()),
                    duration: (!denial && !limited).then(|| "permanent".into()),
                    standing: true,
                    ..Choice::default()
                },
                None,
                GIVEN_ID_PREFIX,
            ),
        };
        // A script or a Fonso can run a command just as well as a person.
        let unknown_hand = !by.verified
            && by.device.is_none()
            && matches!(&group, Some(Group::Report(report)) if report.pressed == "command_line");
        let mut answered_by = by.answered_by();
        if unknown_hand {
            answered_by.kind = "command";
        }
        let mut bare = Entry {
            v: 1,
            kind: kind.into(),
            choice,
            was,
            answered_by,
            ..Entry::default()
        };
        let single = |details: &mut Vec<Pair>| {
            let row = permission.row?;
            let mut first = None;
            for (label, code, member) in [ABOUT, (words.row.0, words.row.1, "scope_label")] {
                if let Some(text) = row_text(row, member) {
                    first = Some(details.len());
                    details.push(filed_line(
                        row,
                        permission.module_id,
                        label,
                        code,
                        member,
                        text,
                    ));
                }
            }
            first
        };
        let kept_and_place = [
            (
                "Kept by",
                "kept_by",
                Some(permission.module),
                Some(Phrase::with(
                    "module_name",
                    json!({"module": thing(permission.module_id, Some(permission.module))}),
                )),
            ),
            (
                words.on.0,
                words.on.1,
                Some(place),
                Some(Phrase::new(scope)),
            ),
        ];
        let mut about = Vec::new();
        let mut details = Vec::new();
        let listed = match &group {
            None => permission
                .row
                .and_then(|row| row_text(row, "subject_label")),
            Some(Group::Revoke(rows)) => common_subject(rows),
            Some(Group::Report(_)) => None,
        };
        let (subject, removal_rows, first_line, more) = if let Some(group) = &group {
            let (rows, extra) = match group {
                Group::Revoke(rows) => (*rows, 0),
                Group::Report(report) => {
                    details.extend(pressed_line(report.pressed, unknown_hand, &words, change));
                    (report.rows, report.more)
                }
            };
            let first = rows.first().and_then(|row| reported_holder(row));
            let rest = rows.len().saturating_sub(1) as u64 + extra;
            if rest == 0 {
                (first, None, single(&mut details), 0)
            } else {
                let subject = first.filter(|first| {
                    rows.iter().all(|row| {
                        reported_holder(row).is_some_and(|who| match &first.agent_id {
                            Some(id) => who.agent_id.as_ref() == Some(id),
                            None => who.agent_id.is_none() && who.label == first.label,
                        })
                    })
                });
                if subject.is_none() {
                    for row in rows {
                        if let Some(id) =
                            reported_holder(row).and_then(|who| known(who.agent_id.as_deref()?))
                        {
                            if !about.contains(&id) {
                                about.push(id);
                            }
                        }
                    }
                }
                if let (Some(row), Some(text)) = (rows.first(), listed) {
                    let (label, code, member) = ABOUT;
                    let module = permission.module_id;
                    details.push(filed_line(row, module, label, code, member, text));
                }
                let start = details.len();
                details.extend(
                    rows.iter()
                        .map(|row| permission_line(row, rows, permission.module_id)),
                );
                details.extend(more_line(extra, words.row));
                (
                    subject,
                    Some(Rows {
                        start,
                        len: rows.len(),
                        more: extra,
                        count_label: words.row,
                    }),
                    Some(start),
                    rest,
                )
            }
        } else {
            (
                permission.row.and_then(holder),
                None,
                single(&mut details),
                0,
            )
        };
        let text = permission
            .exception
            .map(str::to_owned)
            .or_else(|| Some(details.get(first_line?)?.value.clone()))
            .unwrap_or_else(|| format!("a permission in {}", permission.module));
        // On the Permissions page a row's two texts stand together, so its sentence can
        // say just "can read this credential". The title then names the credential, too.
        // A reported sentence has to say by itself what it's about.
        // Its line stands right before the first sentence.
        let named = first_line
            .and_then(|line| line.checked_sub(1))
            .filter(|_| permission.exception.is_none())
            .filter(|_| listed.is_some_and(|about| !has_all_words(&text, about)));
        let title = words.title;
        let text = match named {
            Some(line) => format!("{title} · {} · {text}", details[line].value),
            None => format!("{title} · {text}"),
        };
        bare.summary.text = if more == 0 {
            summary::short(&text)
        } else {
            summary::short_with_suffix(&text, &format!(" · and {more} more"))
        };
        if permission.exception.is_none() {
            // The first row can appear twice on the page, but its words are
            // stored only with its detail. The summary points to that detail.
            let mut facts = json!({
                "detail": first_line, "more": more,
                "filed": permission.row.and_then(|row| filed_words(row, permission.module_id)).is_some(),
            });
            if let Some(line) = named {
                facts["about"] = json!(line);
            }
            bare.summary.phrase = Some(Phrase::with(words.summary, facts));
        }
        details.extend(kept_and_place.into_iter().filter_map(detail));
        let full = Entry {
            subject,
            details,
            removal_rows,
            ..bare.clone()
        };
        let agent_id = full.subject.as_ref().and_then(|who| who.agent_id.clone());
        self.transaction(|tx| {
            let id = if let Some(Group::Report(report)) = group {
                // The report id cannot contain the colon that separates it from the module.
                let id = format!("{id_prefix}{}:{}", permission.module_id, report.id);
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
                // A command of unknown origin, too: the other value means that a Fonso
                // answered for its worker.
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

struct Words {
    title: &'static str,
    summary: &'static str,
    on: (&'static str, &'static str),
    with: (&'static str, &'static str),
    row: (&'static str, &'static str),
}

impl Words {
    fn of(change: Change, denial: bool) -> Self {
        let permission = ("Permission", "permission");
        match (change, denial) {
            (Change::Removed, true) => Self {
                title: "Removed a \"Don't allow\"",
                summary: "history_denial_removed",
                on: ("Removed on", "removed_on"),
                with: ("Removed with", "removed_with"),
                row: permission,
            },
            (Change::Removed, false) => Self {
                title: "Revoked",
                summary: "history_revoked",
                on: ("Revoked on", "revoked_on"),
                with: ("Revoked with", "revoked_with"),
                row: permission,
            },
            (Change::Given { .. }, true) => Self {
                title: "Set a \"Don't allow\"",
                summary: "history_denial_given",
                on: ("Counts on", "counts_on"),
                with: ("Set with", "set_with"),
                row: ("Don't allow", "do_not_allow_rule"),
            },
            (Change::Given { .. }, false) => Self {
                title: "Allowed",
                summary: "history_allowed",
                on: ("Counts on", "counts_on"),
                with: ("Allowed with", "allowed_with"),
                row: permission,
            },
        }
    }
}

/// The line that says what a permission is about, and the member of a row it comes from.
const ABOUT: (&str, &str, &str) = ("About", "about", "subject_label");

/// What all the rows are about, if it's the same thing.
fn common_subject<'a>(rows: &[&'a Value]) -> Option<&'a str> {
    let about = row_text(rows.first()?, "subject_label")?;
    rows.iter()
        .all(|row| row_text(row, "subject_label") == Some(about))
        .then_some(about)
}

/// Whether `text` has every word of `other`, in any order and in any case.
fn has_all_words(text: &str, other: &str) -> bool {
    let words = |text: &str| -> BTreeSet<String> {
        text.to_lowercase()
            .split(|ch: char| !ch.is_alphanumeric())
            .filter(|word| !word.is_empty())
            .map(str::to_owned)
            .collect()
    };
    words(other).is_subset(&words(text))
}

fn row_text<'a>(row: &'a Value, member: &str) -> Option<&'a str> {
    row[member]
        .as_str()
        .map(str::trim)
        .filter(|text| !text.is_empty())
}

fn filed_words(row: &Value, module: &str) -> Option<serde_json::Map<String, Value>> {
    let words = row.get("words")?;
    let fields = words.as_object()?;
    let texts = [
        "subject_label",
        "scope_label",
        "removal_note",
        "line",
        "problem",
    ];
    (serde_json::to_vec(words).ok()?.len() <= 1024
        && texts
            .into_iter()
            .all(|member| row.get(member).is_some() == fields.contains_key(member))
        && fields.keys().all(|member| texts.contains(&member.as_str())))
    .then_some(())?;
    fields
        .iter()
        .map(|(member, word)| {
            let english = if member == "problem" {
                &row[member]["text"]
            } else {
                &row[member]
            };
            let mut word = word.clone();
            super::words::attribute(&mut word, Some(module));
            let checked = super::words::ended::filed_text(&word, english.as_str()?.trim())?;
            Some((member.clone(), checked))
        })
        .collect()
}

fn filed_line(
    row: &Value,
    module: &str,
    label: &'static str,
    code: &'static str,
    member: &str,
    text: &str,
) -> Pair {
    let mut pair = Pair::labeled(label, code, sentence(text));
    pair.phrases.filed = filed_words(row, module).and_then(|mut words| words.remove(member));
    pair
}

fn pressed_line(pressed: &str, unknown_hand: bool, words: &Words, change: Change) -> Option<Pair> {
    use Change::{Given, Removed};
    let (text, code) = match (change, pressed) {
        (Removed, "plugin_off") => ("Switching the plugin off", "by_plugin_off"),
        (Removed, "server_removed") => ("Removing the tool server", "by_server"),
        (Removed, "server_change_accepted") => {
            ("Accepting a change to the tool server", "by_server_change")
        }
        (Removed, "ability_off") => ("Switching the ability off", "by_ability_off"),
        (Removed, "ability_reduced") => (
            "Keeping fewer choices for the ability",
            "by_ability_reduced",
        ),
        (Removed, "plugin_only_read") => ("Choosing “Only read”", "by_plugin_only_read"),
        (Given { .. }, "plugin_on") => ("Switching the plugin on", "by_plugin_on"),
        (Given { .. }, "plugin_read_and_write") => {
            ("Choosing “Read and write”", "by_plugin_read_and_write")
        }
        (Given { .. }, "server_added") => ("Adding the tool server", "by_server_added"),
        (Given { .. }, "rule_added") => ("Adding the rule", "by_rule_added"),
        (Given { .. }, "ability_on") => ("Switching the ability on", "by_ability_on"),
        (Given { .. }, "ability_widened") => {
            ("Keeping more choices for the ability", "by_ability_widened")
        }
        (_, "ability_changed") => ("Changing the choices for abilities", "by_ability_changed"),
        (_, "command_line") if unknown_hand => ("A command (who ran it isn't known)", "by_command"),
        (_, "command_line") => ("Using the command line", "by_command_line"),
        _ => return None,
    };
    Some(Pair::labeled(words.with.0, words.with.1, text).with_value(Phrase::new(code)))
}

/// One of several rows. The text of a row can leave out what it's about, for example
/// "can read this key". Where another row says the same about something else, the line
/// names both, and the entry stays in English.
fn permission_line(row: &Value, rows: &[&Value], module: &str) -> Pair {
    let text = row_text(row, "scope_label").unwrap_or_default();
    let about = row_text(row, "subject_label");
    let (label, code) = if row["effect"] == "deny" {
        ("Don't allow", "do_not_allow_rule")
    } else {
        ("Permission", "permission")
    };
    let same_text = |other: &&Value| {
        row_text(other, "scope_label") == Some(text) && row_text(other, "subject_label") != about
    };
    match about.filter(|_| rows.iter().any(same_text)) {
        Some(about) => Pair::labeled(label, code, sentence(&format!("{about}: {text}"))),
        None => filed_line(row, module, label, code, "scope_label", text),
    }
}

fn more_line(count: u64, (label, code): (&'static str, &'static str)) -> Option<Pair> {
    (count != 0).then(|| {
        Pair::labeled(label, code, format!("and {count} more"))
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

pub(super) const GIVEN_ID_PREFIX: &str = "gv_report_";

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
        HistoryPermission::installed_module_name(text(&holder["module_id"]), label)
    } else {
        label
    }
    .or_else(|| agent_id.clone());
    let label_phrase = if label.is_none() {
        match kind {
            "project" => project
                .as_ref()
                .map(|name| Phrase::with("everyone_in", json!({"project":name}))),
            "operator" => Some(Phrase::new("you")),
            _ => None,
        }
    } else {
        None
    };
    let label = label.or_else(|| match kind {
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
        label_phrase,
        via_worker: kind == "worker",
        project: project.filter(|_| kind == "project"),
        ..EntrySubject::default()
    })
}
