//! A short entry for every answer, kept after the card's own content is deleted.
//! It says who allowed or declined what, when, and from which device.
//!
//! A permission that the person removed, and the deletion of the history itself,
//! have an entry, too.
//!
//! An entry is written in the transaction that records the answer. Cards that
//! expired or were withdrawn have none, because nobody decided anything.
//!
//! An entry never holds what the person typed, sealed inputs, a card's preview,
//! scripts and manifests, statements, envelopes, signatures, digests, or notes to
//! a Fonso. So it is composed from single named members, never from a whole card.
//!
//! Computers and Fonsos inside a sentence that is composed here are written as
//! `{computer:<full id>}` and `{agent:<full id>}`. Their names can change, and an
//! id in the middle of a sentence tells a person nothing, so the names of the day
//! take the place of these two forms when the history is read. Text that somebody
//! else wrote is kept as it is and never searched for them.
use cingulate_decode::{
    hidden_characters::{is_strict_name_hidden, replace_line_hidden, replace_sentence_hidden},
    lowercase_hex, AccessRequest, Target,
};
use rusqlite::{functions::FunctionFlags, params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{unreadable, AccessRecord, ElicitationRecord, Result, State};

mod about;
mod card_words;
mod delete;
mod details;
pub(crate) mod given;
pub(crate) mod phrase;
mod read;
mod removal;
pub(super) mod restore;
pub(crate) mod summary;
#[cfg(test)]
mod tests;
mod words;

pub(crate) use delete::forget_requests;
use phrase::{Line, Said, Summary};
pub use read::{
    HistoryDevice, HistoryEntry, HistoryFilter, HistoryNames, HistoryPage, HistoryPosition,
};
pub use removal::{HistoryPermission, HistoryPerson, PermissionReport};

/// The longest entry in bytes of JSON.
const LONGEST_ENTRY: usize = 8 * 1024;
/// The longest entry with the facts behind its texts. They're kept whole or not at all,
/// so they never say less than the texts beside them.
const LONGEST_WITH_FACTS: usize = 16 * 1024;
/// No text is cut below this many bytes; whole lines are left out instead.
const SHORTEST_CUT: usize = 100;
/// The longest text in an entry that says only what was chosen and by whom.
const LONGEST_BARE_TEXT: usize = 200;

#[derive(Debug, Clone, Default, Serialize)]
struct Entry {
    v: u8,
    kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    only_for: Option<OnlyFor>,
    /// One line that says what was asked, for a list of many entries.
    summary: Summary,
    #[serde(skip_serializing_if = "Option::is_none")]
    requester: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<EntrySubject>,
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prompt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<Target>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    facts: Vec<Pair>,
    /// What exactly was allowed, where the title, prompt and facts don't say it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    details: Vec<Pair>,
    /// What was asked for but not allowed, on a card where the person allowed only
    /// some of it. A card that was declined as a whole has it all in `details`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    refused: Vec<Pair>,
    choice: Choice,
    /// What was removed: a permission (`allow`) or a "Don't allow" (`deny`).
    #[serde(skip_serializing_if = "Option::is_none")]
    was: Option<&'static str>,
    /// The labels that the person selected on a card with lists to pick from.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    picked: Vec<String>,
    answered_by: AnsweredBy,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    shortened: bool,
    #[serde(skip)]
    card_words: Option<Value>,
    #[serde(skip)]
    removal_rows: Option<removal::Rows>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OnlyFor {
    devices: Vec<String>,
    local_desktop: bool,
}

fn private(entry: &serde_json::Map<String, Value>) -> bool {
    entry.contains_key("only_for")
        || entry.get("kind").and_then(Value::as_str) == Some("vault_recovery_transfer")
}

fn visible_to(
    entry: &serde_json::Map<String, Value>,
    route: Option<&crate::RecoveryTransferRoute>,
) -> bool {
    if !private(entry) {
        return true;
    }
    let Some(only_for) = entry
        .get("only_for")
        .and_then(|value| OnlyFor::deserialize(value).ok())
    else {
        return false;
    };
    match route {
        Some(crate::RecoveryTransferRoute::LocalDesktop) => only_for.local_desktop,
        Some(crate::RecoveryTransferRoute::Phone { device }) => only_for.devices.contains(device),
        None => false,
    }
}

/// One line of an entry: what it is, and what it says.
#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct Pair {
    pub(crate) label: String,
    pub(crate) value: String,
    /// The value is a command, which an app shows in a fixed typeface. Set only for
    /// a command that Approvals itself put here, never by what a label says.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(crate) code: bool,
    #[serde(skip)]
    pub(crate) phrases: Line,
}

impl Pair {
    pub(crate) fn new(label: impl Into<String>, value: impl Into<String>, phrases: Line) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
            code: false,
            phrases,
        }
    }

    pub(crate) fn labeled(
        label: &'static str,
        code: &'static str,
        value: impl Into<String>,
    ) -> Self {
        Self::new(
            label,
            value,
            Line {
                l: Some(phrase::Phrase::new(code)),
                ..Line::default()
            },
        )
    }

    pub(crate) fn with_value(mut self, phrase: phrase::Phrase) -> Self {
        self.phrases.p.push(phrase);
        self
    }

    /// A card fact is either one phrase or a value shown as it was written.
    pub(crate) fn card_words(&self) -> Value {
        let value = match self.phrases.p.as_slice() {
            [] => Some(json!("as_written")),
            [phrase] => phrase.for_card(),
            _ => None,
        };
        json!({"label": self.phrases.l.as_ref().and_then(phrase::Phrase::for_card), "value": value})
    }
}

#[derive(Debug, Clone, Default, Serialize)]
struct EntrySubject {
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    head_agent_id: Option<String>,
    label: String,
    #[serde(skip)]
    label_phrase: Option<phrase::Phrase>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    via_worker: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    worker_title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    federated: Option<Value>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    quick_session: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    project: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
struct Choice {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    effect: Option<String>,
    /// The choice allowed exactly one use. Entries can lack this and the members
    /// below.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    once: bool,
    /// How long it allows something, as the card or the signed answer calls it.
    #[serde(skip_serializing_if = "Option::is_none")]
    duration: Option<String>,
    /// The person's device signed at least one permission with this answer.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    signed: bool,
    /// A reported press left a rule standing without a signed answer from a card.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    standing: bool,
    /// Shortening the entry can leave no room for any of the refused items.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    partial: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
struct AnsweredBy {
    /// `person`, `fonso` when a Fonso answered for its own worker, or `command` when a
    /// command changed a permission and nobody knows who ran it.
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    surface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    place: Option<String>,
    /// The person confirmed "Verify it's you" for this answer.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    verified: bool,
}

/// A row of `answer_history`, without the id it belongs to.
#[derive(Serialize)]
struct Row {
    answered_at_ms: i64,
    agent_id: Option<String>,
    by_person: bool,
    entry_json: String,
    /// The Fonsos the entry is about, apart from `agent_id`. Migration 38 reads the
    /// members above as JSON and doesn't know this one; migration 43 adds it.
    #[serde(skip)]
    about: Vec<String>,
}

/// Write the entry of a card that was just answered.
pub(crate) fn record_card(
    conn: &Connection,
    record: &ElicitationRecord,
    program_computer: Option<&str>,
) -> Result<()> {
    insert(conn, &record.elicitation_id, card(record, program_computer))
}

/// Write the entry of a permission request that a person or a Fonso answered.
pub(crate) fn record_request(conn: &Connection, record: &AccessRecord) -> Result<()> {
    insert(conn, &record.elicitation_id, request(record))
}

/// Take back the entry of an answer that never counted.
pub(crate) fn forget(conn: &Connection, id: &str) -> Result<()> {
    conn.execute(
        "DELETE FROM answer_history_agents WHERE seq IN \
         (SELECT seq FROM answer_history WHERE elicitation_id=?1)",
        [id],
    )?;
    conn.execute("DELETE FROM answer_history WHERE elicitation_id=?1", [id])?;
    Ok(())
}

fn insert(conn: &Connection, id: &str, row: Option<Row>) -> Result<()> {
    if let Some(row) = row {
        conn.execute(
            "INSERT INTO answer_history(elicitation_id,answered_at_ms,agent_id,by_person,entry_json) \
             VALUES (?1,?2,?3,?4,?5)",
            params![
                id,
                row.answered_at_ms,
                row.agent_id,
                row.by_person,
                row.entry_json
            ],
        )?;
        about::insert(
            conn,
            conn.last_insert_rowid(),
            row.answered_at_ms,
            row.by_person,
            row.agent_id.as_deref(),
            &row.about,
        )?;
    }
    Ok(())
}

const MIGRATION_FUNCTION: &str = "cingulate_migration38_answer";
const ABOUT_MIGRATION_FUNCTION: &str = "cingulate_migration43_about";

/// Migrations are SQL only. This function turns the answers that a store already
/// holds into rows of the history, as JSON. It returns NULL for a record that
/// isn't answered or that this version can't read, so an odd record can't stop
/// the migration.
pub(crate) fn register_migration(conn: &Connection) -> rusqlite::Result<()> {
    conn.create_scalar_function(
        MIGRATION_FUNCTION,
        3,
        FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
        |context| {
            let text = |index| context.get_raw(index).as_str().ok();
            let row = match (text(0), text(1), text(2)) {
                (Some("card"), Some(id), Some(raw)) => {
                    unreadable::decode(id, raw).and_then(|record| card(&record, None))
                }
                (Some("request"), Some(id), Some(raw)) => {
                    unreadable::decode(id, raw).and_then(|record| request(&record))
                }
                _ => None,
            };
            Ok(row.map(|row| json!(row).to_string()))
        },
    )?;
    // The Fonsos that a stored card is about, as a JSON list. NULL for a card that
    // this version can't read.
    conn.create_scalar_function(
        ABOUT_MIGRATION_FUNCTION,
        2,
        FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
        |context| {
            let text = |index| context.get_raw(index).as_str().ok();
            let card = text(0)
                .zip(text(1))
                .and_then(|(id, raw)| unreadable::decode(id, raw));
            Ok(card.map(|card| json!(about::of_card(&card)).to_string()))
        },
    )
}

pub(crate) fn unregister_migration(conn: &Connection) -> rusqlite::Result<()> {
    conn.remove_function(MIGRATION_FUNCTION, 3)?;
    conn.remove_function(ABOUT_MIGRATION_FUNCTION, 2)
}

fn card(record: &ElicitationRecord, program_computer: Option<&str>) -> Option<Row> {
    if record.state != State::Answered {
        return None;
    }
    let id = record.answered_choice_id.as_deref()?;
    let option = record.request.options.iter().find(|option| option.id == id);
    let bare = Entry {
        v: 1,
        kind: record.request.kind.clone(),
        only_for: record
            .request
            .vault_recovery_transfer
            .as_ref()
            .map(|transfer| OnlyFor {
                devices: transfer.eligible_devices.clone(),
                local_desktop: transfer.local_desktop,
            }),
        summary: Summary::new(summary::short(&record.request.title), None),
        choice: Choice {
            id: line(id),
            label: option.map(|option| sentence(record.taken_label(option))),
            effect: option.map(|option| option.effect.clone()),
            once: option.is_some_and(|option| option.once),
            duration: details::duration(record, id).map(str::to_owned),
            signed: option.is_some_and(|option| option.effect == "grant")
                && (record.option_grant_containers.is_some()
                    || details::signed(&record.request, id)),
            standing: false,
            partial: record.secret_use_answer.as_ref().is_some_and(|answer| {
                answer.decision == "allow"
                    && answer.items.iter().any(|item| item.decision == "decline")
            }),
        },
        answered_by: AnsweredBy {
            kind: "person",
            agent_id: None,
            surface: record.answered_surface.as_deref().map(line),
            device: record.answered_device.as_deref().map(line),
            place: None,
            verified: record.presence.as_deref() == Some("verified"),
        },
        ..Entry::default()
    };
    let subject = &record.subject;
    let head_agent_id = known(&subject.head_agent_id);
    let asked = details::of_card(record, id, program_computer);
    let summary = summary::of_card(record, id);
    let full = asked.ok().zip(summary.ok()).map(|(asked, summary)| Entry {
        summary,
        requester: Some(line(&record.requester)),
        subject: Some(EntrySubject {
            agent_id: subject.agent_id.as_deref().and_then(known),
            head_agent_id: head_agent_id.clone(),
            label: sentence(&subject.label),
            label_phrase: None,
            via_worker: subject.via_worker,
            worker_title: subject.worker_title.as_deref().map(sentence),
            federated: subject.federated.clone().map(shown),
            quick_session: record.quick_session,
            project: None,
        }),
        title: Some(sentence(&record.request.title)),
        prompt: Some(sentence(&record.request.prompt)),
        target: Some(Target {
            kind: line(&record.request.target.kind),
            label: sentence(&record.request.target.label),
            id: record.request.target.id.as_deref().map(line),
        }),
        facts: record
            .request
            .facts
            .iter()
            // The digest of an automation's code, which tells a person nothing.
            .filter(|fact| !lowercase_hex(&fact.value, 64))
            .map(|fact| Pair {
                label: sentence(&fact.label),
                value: sentence(&fact.value),
                ..Pair::default()
            })
            .collect(),
        details: asked.details,
        refused: asked.refused,
        picked: details::picked(record),
        card_words: card_words::retained(record, option),
        ..bare.clone()
    });
    Some(Row {
        answered_at_ms: record.answered_at_ms?,
        agent_id: head_agent_id.or_else(|| subject.agent_id.as_deref().and_then(known)),
        by_person: true,
        entry_json: write(&record.elicitation_id, full, bare),
        about: about::of_card(record),
    })
}

fn request(record: &AccessRecord) -> Option<Row> {
    // An outcome such as `access_withdrawn` is no answer.
    if record.state != "settled" {
        return None;
    }
    let id = record.outcome.as_deref()?;
    let (label, effect) = record.shown_choice(id);
    let attempt = record
        .attempts
        .iter()
        .rev()
        .find(|attempt| attempt.result == "accepted" && attempt.answer == id);
    let answered_by = if record.answered_by.as_deref() == Some("head") {
        AnsweredBy {
            kind: "fonso",
            agent_id: attempt
                .and_then(|attempt| attempt.answered_by.as_ref()?.agent_id.as_deref())
                .and_then(known),
            ..AnsweredBy::default()
        }
    } else {
        AnsweredBy {
            kind: "person",
            agent_id: None,
            surface: attempt.and_then(|attempt| attempt.via.as_deref()).map(line),
            device: attempt
                .and_then(|attempt| attempt.device.as_deref())
                .map(line),
            place: None,
            verified: record.presence.as_deref() == Some("verified"),
        }
    };
    let (title, prompt, facts) = record.phone_description(None, None);
    let bare = Entry {
        v: 1,
        summary: summary::of_request(&record.request),
        kind: match record.request {
            AccessRequest::ToolPermission { .. } => "tool_permission",
            AccessRequest::MacosPermission { .. } => "macos_permission",
        }
        .into(),
        choice: Choice {
            id: line(id),
            label: Some(label.text),
            effect: Some(effect.into()),
            once: id == "allow_scope" && record.command().is_some(),
            ..Choice::default()
        },
        answered_by,
        ..Entry::default()
    };
    let head = record
        .identity
        .head
        .as_ref()
        .unwrap_or(&record.identity.asker);
    let agent_id = head.agent_id.as_deref().and_then(known);
    let full = Entry {
        requester: Some(line(&record.identity.principal)),
        subject: Some(EntrySubject {
            agent_id: agent_id.clone(),
            head_agent_id: agent_id.clone(),
            label: sentence(&record.subject_label(None)),
            label_phrase: None,
            via_worker: record.identity.scope_kind == "worker",
            worker_title: record.identity.worker_title.as_deref().map(sentence),
            federated: None,
            quick_session: record.quick_session(),
            project: record.identity.project.as_deref().map(sentence),
        }),
        title: Some(sentence(&title.text)),
        prompt: Some(sentence(&prompt.text)),
        facts: facts
            .into_iter()
            .map(|mut fact| {
                fact.label = sentence(&fact.label);
                fact.value = sentence(&fact.value);
                fact
            })
            .collect(),
        card_words: record.request.words().and_then(|words| {
            // Only tool permission requests can be answered. Keep their filed
            // reason rather than guessing who wrote the words from its spelling.
            Some(json!({"reason": words.get("reason")?}))
        }),
        ..bare.clone()
    };
    Some(Row {
        answered_at_ms: record.settled_at_ms?,
        agent_id,
        by_person: bare.answered_by.kind == "person",
        entry_json: write(&record.elicitation_id, Some(full), bare),
        about: Vec::new(),
    })
}

fn known(id: &str) -> Option<String> {
    (!id.trim().is_empty()).then(|| line(id))
}

/// The texts are drawn later on a page that has none of a card's checks, so
/// characters that hide or reorder something are replaced here, as on cards.
fn sentence(text: &str) -> String {
    replace_sentence_hidden(text)
}

fn line(text: &str) -> String {
    replace_line_hidden(text)
}

/// A command, or what a Fonso wrote about it, can have several lines, but
/// nothing in it may hide.
fn lines(text: &str) -> String {
    sentence(text)
        .chars()
        .map(|c| match c {
            '\n' | '\t' => c,
            c if is_strict_name_hidden(c) => cingulate_decode::hidden_characters::REPLACEMENT,
            c => c,
        })
        .collect()
}

/// JSON from another module, without its null members.
fn shown(value: Value) -> Value {
    match value {
        Value::String(text) => sentence(&text).into(),
        Value::Array(items) => items.into_iter().map(shown).collect(),
        Value::Object(members) => members
            .into_iter()
            .filter(|(_, value)| !value.is_null())
            .map(|(key, value)| (key, shown(value)))
            .collect(),
        other => other,
    }
}

/// The JSON of `full`, shortened if it's too long. An answer must never fail
/// because its entry can't be composed, so then only `bare` is kept: what was
/// chosen, and by whom.
fn write(id: &str, full: Option<Entry>, mut bare: Entry) -> String {
    if let Some(json) = full.and_then(fit) {
        return json;
    }
    tracing::warn!(
        card = id,
        "the history can't say what this answer was about, only what was chosen"
    );
    let choice = &mut bare.choice;
    let by = &mut bare.answered_by;
    for text in [
        Some(&mut bare.kind),
        Some(&mut choice.id),
        choice.label.as_mut(),
        choice.effect.as_mut(),
        by.agent_id.as_mut(),
        by.surface.as_mut(),
        by.device.as_mut(),
    ]
    .into_iter()
    .flatten()
    {
        bare.shortened |= cut(text, LONGEST_BARE_TEXT);
    }
    with_facts(json(&bare), &bare)
}

fn json(entry: &Entry) -> String {
    serde_json::to_string(entry).expect("history entry serialization")
}

fn with_facts(mut text: String, entry: &Entry) -> String {
    const MEMBER: &str = ",\"said\":";
    // The card's facts can be large on their own. Keep the facts of the
    // history's own words even when the card's won't fit beside them.
    for keep_card in [entry.card_words.is_some(), false] {
        let Some(said) = Said::of(entry, keep_card) else {
            break;
        };
        let said_json = serde_json::to_string(&said).expect("history phrase serialization");
        if text.len() + MEMBER.len() + said_json.len() <= LONGEST_WITH_FACTS {
            text.pop(); // Put the member inside the entry's closing brace.
            text.push_str(MEMBER);
            text.push_str(&said_json);
            text.push('}');
            break;
        }
        if !keep_card {
            break;
        }
    }
    text
}

/// Shorten an entry to `LONGEST_ENTRY`. What was refused goes first, the longest
/// lines before the others, then the details, the facts and the prompt. If that isn't enough, lines
/// are left out from the end. `None` if even that doesn't help.
fn fit(mut entry: Entry) -> Option<String> {
    let whole = json(&entry);
    if whole.len() <= LONGEST_ENTRY {
        return Some(with_facts(whole, &entry));
    }
    entry.shortened = true;
    fn values(facts: &mut [Pair]) -> Vec<&mut String> {
        facts.iter_mut().map(|fact| &mut fact.value).collect()
    }
    let parts: [fn(&mut Entry) -> Vec<&mut String>; 4] = [
        |entry| values(&mut entry.refused),
        |entry| values(&mut entry.details),
        |entry| values(&mut entry.facts),
        |entry| entry.prompt.iter_mut().collect(),
    ];
    for part in parts {
        let with_limit = |limit| {
            let mut entry = entry.clone();
            for text in part(&mut entry) {
                cut(text, limit);
            }
            entry
        };
        // The largest limit that is short enough cuts only the longest texts.
        let (mut fits, mut too_long) = (SHORTEST_CUT, LONGEST_ENTRY);
        if json(&with_limit(fits)).len() <= LONGEST_ENTRY {
            while too_long - fits > 1 {
                let middle = fits + (too_long - fits) / 2;
                if json(&with_limit(middle)).len() <= LONGEST_ENTRY {
                    fits = middle;
                } else {
                    too_long = middle;
                }
            }
            return Some(json(&with_limit(fits)));
        }
        entry = with_limit(SHORTEST_CUT);
    }
    let without = |mut lines: usize| {
        let mut entry = entry.clone();
        if let Some(rows) = entry.removal_rows {
            rows.without(&mut entry.details, lines);
        } else {
            for list in [&mut entry.refused, &mut entry.details, &mut entry.facts] {
                let kept = list.len().saturating_sub(lines);
                lines -= list.len() - kept;
                list.truncate(kept);
            }
        }
        json(&entry)
    };
    // The fewest lines without which it is short enough.
    let (mut too_few, mut enough) = (
        0,
        entry.refused.len() + entry.details.len() + entry.facts.len(),
    );
    let mut short = Some(without(enough)).filter(|short| short.len() <= LONGEST_ENTRY)?;
    while enough - too_few > 1 {
        let middle = too_few + (enough - too_few) / 2;
        let tried = without(middle);
        if tried.len() <= LONGEST_ENTRY {
            (enough, short) = (middle, tried);
        } else {
            too_few = middle;
        }
    }
    Some(short)
}

/// Cut `text` to at most `limit` bytes, the "…" included. Says whether it did.
fn cut(text: &mut String, limit: usize) -> bool {
    const END: &str = "…";
    if text.len() <= limit {
        return false;
    }
    let mut end = limit.saturating_sub(END.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    // Half an id can't be replaced by a name any more.
    if let Some(open) = text.rfind('{') {
        let rest = &text[open..];
        if !rest.contains('}') && PLACEHOLDERS.iter().any(|form| rest.starts_with(form)) {
            text.truncate(open);
        }
    }
    text.push_str(END);
    true
}

const PLACEHOLDERS: [&str; 2] = ["{computer:", "{agent:"];

/// Stands for a computer in text that is composed here. `id` is a machine id, or
/// a `fed-computer:` member id where a statement names the computer that way.
fn computer(id: &str) -> String {
    format!("{{computer:{}}}", line(id))
}

fn agent(id: &str) -> String {
    format!("{{agent:{}}}", line(id))
}
