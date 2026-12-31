//! Pages of the history for apps, newest first.
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use cingulate_decode::lowercase_hex;
use cingulate_grant::short_id;
use rusqlite::{params_from_iter, ToSql};
use serde_json::{json, Map, Value};

use super::{about, words, PLACEHOLDERS};
use crate::{record::camel, report_unreadable, ConsentStore, Result};

/// Which entries to read. Without a member, all of them.
#[derive(Debug, Clone, Copy, Default)]
pub struct HistoryFilter<'a> {
    /// Answers of the person, or answers of Fonsos for their workers.
    pub by_person: Option<bool>,
    /// A Fonso that asked, itself or through a worker, or that the card was for.
    pub agent_id: Option<&'a str>,
}

/// A place in the history's order. It says where to go on, not which entry was
/// read last, so it stays usable when that entry is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryPosition {
    answered_at_ms: i64,
    seq: i64,
}

impl HistoryPosition {
    const NEWEST: Self = Self {
        answered_at_ms: i64::MAX,
        seq: i64::MAX,
    };

    /// Read what `Display` wrote; `None` for any other text.
    pub fn parse(text: &str) -> Option<Self> {
        let (at, seq) = text.strip_prefix("h1.")?.split_once('.')?;
        let position = Self {
            answered_at_ms: at.parse().ok()?,
            seq: seq.parse().ok()?,
        };
        // `parse` also takes "+1" and "01".
        (position.to_string() == text).then_some(position)
    }
}

impl fmt::Display for HistoryPosition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "h1.{}.{}", self.answered_at_ms, self.seq)
    }
}

pub struct HistoryPage {
    pub entries: Vec<HistoryEntry>,
    /// Older entries follow that also pass the filter.
    pub more: bool,
}

/// The names of today, by the ids that `HistoryEntry` gives out.
#[derive(Debug, Default)]
pub struct HistoryNames {
    pub agents: BTreeMap<String, String>,
    pub computers: BTreeMap<String, String>,
    pub devices: BTreeMap<String, HistoryDevice>,
}

/// What is known today about a device that answered.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HistoryDevice {
    pub name: Option<String>,
    /// What it is, in Connected Devices' own word.
    pub class: Option<String>,
    /// Connected Devices says that it isn't paired any more.
    pub removed: bool,
}

/// One entry in the form that apps get, still with ids inside its sentences.
pub struct HistoryEntry {
    position: HistoryPosition,
    wire: Map<String, Value>,
    said: Value,
}

impl ConsentStore {
    /// At most `limit` entries that are older than `before`.
    pub fn history(
        &self,
        filter: HistoryFilter<'_>,
        before: Option<HistoryPosition>,
        limit: usize,
    ) -> Result<HistoryPage> {
        self.history_for(filter, before, limit, None)
    }

    pub fn history_for(
        &self,
        filter: HistoryFilter<'_>,
        before: Option<HistoryPosition>,
        limit: usize,
        route: Option<&crate::RecoveryTransferRoute>,
    ) -> Result<HistoryPage> {
        let before = before.unwrap_or(HistoryPosition::NEWEST);
        let (sql, values) = select(&filter, &before);
        self.read(|conn| {
            let mut query = conn.prepare(&sql)?;
            let mut rows = query.query(params_from_iter(values))?;
            let mut page = HistoryPage {
                entries: Vec::new(),
                more: false,
            };
            while let Some(row) = rows.next()? {
                let position = HistoryPosition {
                    answered_at_ms: row.get(0)?,
                    seq: row.get(1)?,
                };
                let id: String = row.get(2)?;
                // An odd row must not end the page: those behind it would be lost.
                let Ok(mut stored) =
                    serde_json::from_str::<Map<String, Value>>(&row.get::<_, String>(3)?)
                else {
                    report_unreadable(&id);
                    continue;
                };
                if !super::visible_to(&stored, route) {
                    continue;
                }
                stored.remove("only_for");
                if page.entries.len() == limit {
                    page.more = true;
                    break;
                }
                let mut said = stored.remove("said").unwrap_or_default();
                if let Some(card) = said.get_mut("card") {
                    words::attribute(card, stored.get("requester").and_then(Value::as_str));
                }
                let mut wire = wire(id, position.answered_at_ms, stored);
                let about = about::of_entry(conn, position.seq)?;
                if !about.is_empty() {
                    wire.insert("about".into(), about.into());
                }
                page.entries.push(HistoryEntry {
                    position,
                    wire,
                    said,
                });
            }
            Ok(page)
        })
    }
}

/// The query for a page, and its values in the order of the question marks.
pub(super) fn select<'a>(
    filter: &'a HistoryFilter<'a>,
    before: &'a HistoryPosition,
) -> (String, Vec<&'a dyn ToSql>) {
    let mut values: Vec<&dyn ToSql> = vec![&before.answered_at_ms, &before.seq];
    values.extend(filter.by_person.as_ref().map(|by| by as &dyn ToSql));
    values.extend(filter.agent_id.as_ref().map(|id| id as &dyn ToSql));
    // The key of the agents' table gives one agent's entries in the right order. It
    // holds `by_person`, too, so an entry of another answerer is passed over without
    // being read. CROSS JOIN keeps SQLite from starting with the other table.
    let (place, from) = if filter.agent_id.is_some() {
        (
            "named",
            "answer_history_agents AS named CROSS JOIN answer_history AS entry ON entry.seq=named.seq",
        )
    } else {
        ("entry", "answer_history AS entry")
    };
    let by_person = filter
        .by_person
        .map_or(String::new(), |_| format!(" AND {place}.by_person=?"));
    let agent_id = filter.agent_id.map_or("", |_| " AND named.agent_id=?");
    let sql = format!(
        "SELECT entry.answered_at_ms,entry.seq,entry.elicitation_id,entry.entry_json FROM {from} \
         WHERE ({place}.answered_at_ms,{place}.seq)<(?,?){by_person}{agent_id} \
         ORDER BY {place}.answered_at_ms DESC, {place}.seq DESC"
    );
    (sql, values)
}

/// What was answered, in words that are the same in every app.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Finished {
    pub word: String,
    /// The answer left a permission behind that outlasts the one call.
    pub standing: bool,
}

/// `None` if the entry doesn't say what the choice does.
pub(super) fn finished(kind: &str, choice: &Value, refused: bool) -> Option<Finished> {
    let text = |member: &str| choice.get(member).and_then(Value::as_str);
    let is = |member: &str| choice.get(member) == Some(&json!(true));
    let (id, label) = (text("id").unwrap_or_default(), text("label"));
    let (word, lasts) = match (text("effect")?, text("duration")) {
        (effect @ ("decline" | "remove" | "delete"), _) => {
            let word = match effect {
                // Entries from before 0.90.0 say "Removed" for a permission, too.
                "remove" => label.unwrap_or("Removed"),
                "delete" => "Deleted",
                _ => "Not allowed",
            };
            return Some(Finished {
                word: word.into(),
                standing: is("standing"),
            });
        }
        ("lift", _) if kind == "denial_lifted" => ("Allowed again", false),
        // The options of such a card aren't about allowing something. Only a
        // settings card has an approval among its choices of this kind.
        ("choose", _) if kind != "config_plan" => (label?, false),
        (_, Some("once")) => ("Allowed once", false),
        _ if is("once") || matches!(id, "allow_once" | "run_once" | "once") => {
            ("Allowed once", false)
        }
        // One answer for several steps of a run that cost money.
        _ if id == "allow_run" => ("Allowed for this run", false),
        (_, Some("hour")) => ("Allowed for an hour", true),
        (_, Some("session")) => ("Allowed for a day", true),
        // Entries from before 0.87.0 say "Allow for this task" for every session.
        _ if id == "allow_scope" => match label {
            Some(label) if label.starts_with("Always allow") => ("Always allowed", true),
            Some(label)
                if label.ends_with("until this worker ends")
                    || label.starts_with("Until this worker ends, ") =>
            {
                ("Allowed for this worker", true)
            }
            _ => ("Allowed for this task", true),
        },
        (_, Some("permanent" | "lasting")) => ("Always allowed", true),
        _ if id == "always_programs"
            || label.is_some_and(|label| label.starts_with("Always allow")) =>
        {
            ("Always allowed", true)
        }
        _ => ("Allowed", false),
    };
    Some(Finished {
        word: if refused { "Allowed in part" } else { word }.to_owned(),
        standing: lasts || is("signed") || is("standing"),
    })
}

/// Only these members reach an app, so one that is recorded later doesn't get out
/// unnoticed.
fn wire(id: String, answered_at_ms: i64, stored: Map<String, Value>) -> Map<String, Value> {
    const MEMBERS: [&str; 14] = [
        "kind",
        "subject",
        "summary",
        "title",
        "prompt",
        "target",
        "facts",
        "details",
        "refused",
        "choice",
        "picked",
        "answered_by",
        "shortened",
        "was",
    ];
    let mut wire = Map::new();
    wire.insert("id".into(), id.into());
    wire.insert("answeredAtMs".into(), answered_at_ms.into());
    let kind = stored
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let choice = stored.get("choice").unwrap_or(&Value::Null);
    // Older entries say it only by listing what the person refused.
    let partial = choice["partial"] == true || stored.contains_key("refused");
    let finished = finished(kind, choice, partial);
    for (member, value) in stored {
        if !MEMBERS.contains(&member.as_str()) {
            continue;
        }
        let value = match (member.as_str(), value) {
            // `federated` says which paired computer asked. Apps read it from cards already,
            // so its members keep the spelling that they have there.
            ("subject" | "answered_by", Value::Object(members)) => members
                .into_iter()
                .map(|(member, value)| (camel(&member), value))
                .collect(),
            ("choice", Value::Object(mut choice)) => {
                choice.retain(|member, _| matches!(member.as_str(), "id" | "label" | "effect"));
                if let Some(finished) = &finished {
                    choice.insert("answer".into(), json!(finished.word));
                    if finished.standing {
                        choice.insert("standing".into(), json!(true));
                    }
                }
                choice.into()
            }
            (_, value) => value,
        };
        wire.insert(camel(&member), value);
    }
    wire
}

#[cfg(test)]
impl HistoryEntry {
    pub(super) fn wire(&self) -> &Map<String, Value> {
        &self.wire
    }

    pub(super) fn from_wire(wire: Map<String, Value>) -> Self {
        Self {
            position: HistoryPosition::NEWEST,
            wire,
            said: Value::Null,
        }
    }
}

impl HistoryEntry {
    pub fn position(&self) -> HistoryPosition {
        self.position
    }

    /// The Fonsos that the entry is about and the one that answered.
    pub fn agents(&self) -> impl Iterator<Item = &str> {
        let about = self.wire.get("about").and_then(Value::as_array);
        [
            ("subject", "agentId"),
            ("subject", "headAgentId"),
            ("answeredBy", "agentId"),
        ]
        .into_iter()
        .filter_map(|(part, member)| self.wire.get(part)?.get(member)?.as_str())
        .chain(about.into_iter().flatten().filter_map(Value::as_str))
    }

    /// The fingerprint of the paired device that the answer came from.
    pub fn device(&self) -> Option<&str> {
        self.wire.get("answeredBy")?.get("device")?.as_str()
    }

    /// Collect the ids inside the sentences: Fonsos, and computers by their machine
    /// id or as `fed-computer:` and their fingerprint.
    pub fn collect_named(&self, agents: &mut BTreeSet<String>, computers: &mut BTreeSet<String>) {
        if !self.said.is_null() {
            words::collect_named(&self.said, agents, computers);
            computers.extend(words::program_computers(&self.said).map(|(id, _)| id.to_owned()));
            return;
        }
        composed(&mut self.wire.clone(), |text| {
            replace(text, |form, id| {
                match form {
                    Form::Agent => agents.insert(id.to_owned()),
                    Form::Computer => computers.insert(id.to_owned()),
                };
                String::new()
            });
        });
    }

    /// The entry with names in its sentences. Where there is none, it says what a
    /// card says then.
    pub fn show(mut self, names: &HistoryNames) -> Value {
        self.name_the_filer();
        // The history already looks up the lead on a worker's card. Change
        // only the actor that Approvals wrote, not the command or paths after it.
        if self.wire.get("kind").and_then(Value::as_str) == Some("tool_permission") {
            let lead = self
                .wire
                .get("subject")
                .filter(|subject| subject["viaWorker"] == true)
                .and_then(|subject| subject["headAgentId"].as_str())
                .and_then(|id| names.agents.get(id));
            if let (Some(lead), Some(Value::String(prompt))) = (lead, self.wire.get_mut("prompt")) {
                if let Some(rest) = prompt.strip_prefix("A Fonso wants to ") {
                    *prompt = format!("{} wants to {rest}", crate::access::worker_of(lead));
                }
            }
        }
        if let Some(device) = self.device().and_then(|id| names.devices.get(id)) {
            let by = &mut self.wire["answeredBy"];
            if let Some(name) = &device.name {
                by["deviceName"] = json!(name);
            }
            // The desktop app on a paired computer has a pairing of its own, of class `app`.
            let kind = match device.class.as_deref() {
                Some("computer" | "app") => Some("computer"),
                Some("phone") => Some("phone"),
                _ => None,
            };
            if let Some(kind) = kind {
                by["deviceKind"] = json!(kind);
            }
            if device.removed {
                by["deviceRemoved"] = json!(true);
            }
        }
        let words = if self.said.is_null() {
            None
        } else {
            words::of(&self.wire.clone(), &mut self.wire, &self.said, names)
        };
        if let Some(words) = words {
            self.wire.insert("words".into(), words);
        } else {
            self.resolve_english(names);
        }
        json!(self.wire)
    }

    /// Where no Fonso asked, the label is the id of the service that filed the card.
    /// The card has the service's name beside it, an entry has only this label.
    fn name_the_filer(&mut self) {
        let kind = self.wire.get("kind").and_then(Value::as_str);
        let kind = kind.unwrap_or_default().to_owned();
        let Some(label) = (self.wire.get_mut("subject")).and_then(|s| s.get_mut("label")) else {
            return;
        };
        let name = (label.as_str())
            .and_then(|principal| crate::principal::card_requester_name(principal, &kind));
        if let Some(name) = name {
            *label = json!(name);
        }
    }

    fn resolve_english(&mut self, names: &HistoryNames) {
        let mut ids = BTreeSet::new();
        self.collect_named(&mut BTreeSet::new(), &mut ids);
        let fingerprints: Vec<_> = ids.iter().map(|id| fingerprint(id).to_owned()).collect();
        let captured: BTreeMap<_, _> = words::program_computers(&self.said).collect();
        let computer = |id: &str| {
            names
                .computers
                .get(id)
                .map(String::as_str)
                .or_else(|| captured.get(id).copied())
                .map(str::to_owned)
                .unwrap_or_else(|| {
                    format!(
                        "Unknown computer ‹{}›",
                        short_id(fingerprint(id), &fingerprints)
                    )
                })
        };
        if self.said.is_null() {
            composed(&mut self.wire, |text| {
                *text = replace(text, |form, id| match form {
                    Form::Agent => names.agents.get(id).map_or(id, String::as_str).to_owned(),
                    Form::Computer => computer(id),
                });
            });
        } else {
            let fallbacks = HistoryNames {
                computers: ids
                    .into_iter()
                    .map(|id| {
                        let name = computer(&id);
                        (id, name)
                    })
                    .collect(),
                agents: names.agents.clone(),
                ..HistoryNames::default()
            };
            words::resolve(&mut self.wire, &self.said, &fallbacks);
        }
    }
}

fn fingerprint(id: &str) -> &str {
    id.strip_prefix("fed-computer:").unwrap_or(id)
}

/// Keep the old name substitution for entries without facts, which have no way
/// to tell a generated name slot from a literal marker in a composed sentence.
pub(super) fn composed(entry: &mut Map<String, Value>, mut visit: impl FnMut(&mut String)) {
    // A module's report has finished text. Only texts of signed permissions have
    // markers that names replace; what looks like one here is ordinary text.
    if entry
        .get("id")
        .and_then(Value::as_str)
        .is_some_and(|id| id.starts_with(super::removal::GIVEN_ID_PREFIX))
    {
        return;
    }
    let kind = entry
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let grant = matches!(kind.as_str(), "grant" | "permission_given");
    if grant || matches!(kind.as_str(), "denial_lifted" | "vault_recovery_passkey") {
        if let Some(Value::String(summary)) = entry.get_mut("summary") {
            visit(summary);
        }
    }
    for list in ["details", "refused"] {
        for pair in entry
            .get_mut(list)
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            if let Some(Value::String(label)) = pair.get_mut("label").filter(|_| grant) {
                visit(label);
            }
            if let Some(Value::String(value)) = pair.get_mut("value") {
                let composed = match kind.as_str() {
                    "grant" | "permission_given" | "denial_lifted" => true,
                    // "Used by sudo on" and the computer, and nothing else.
                    "secret_use" => value.strip_prefix("Used by sudo on ").is_some_and(|rest| {
                        rest.starts_with('{') && rest.find('}') == Some(rest.len() - 1)
                    }),
                    // What an automation may use ends with the version that may use
                    // it and its computer.
                    "flow_install" => value
                        .rsplit(" · ")
                        .next()
                        .is_some_and(|last| last.starts_with("Version ") && last.ends_with('}')),
                    _ => false,
                };
                if composed {
                    visit(value);
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Form {
    Computer,
    Agent,
}

/// `text` with each `{computer:<id>}` and `{agent:<id>}` replaced once. What comes
/// in isn't searched again.
fn replace(text: &str, mut name: impl FnMut(Form, &str) -> String) -> String {
    let [computer, agent] = PLACEHOLDERS;
    let mut shown = String::new();
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        shown.push_str(&rest[..open]);
        rest = &rest[open..];
        let found = [(computer, Form::Computer), (agent, Form::Agent)]
            .into_iter()
            .find_map(|(prefix, form)| Some((form, rest.strip_prefix(prefix)?.split_once('}')?)));
        match found {
            Some((form, (id, after)))
                if match form {
                    Form::Computer => lowercase_hex(fingerprint(id), 32),
                    Form::Agent => !id.is_empty(),
                } =>
            {
                shown.push_str(&name(form, id));
                rest = after;
            }
            _ => {
                shown.push('{');
                rest = &rest[1..];
            }
        }
    }
    shown + rest
}
