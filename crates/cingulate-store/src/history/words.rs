//! Turn stored facts into the history's public text form. A row is translated
//! only when every text that the app needs can be served without changing it.
use std::collections::BTreeSet;

use cingulate_decode::hidden_characters::{is_sentence_hidden, REPLACEMENT};
use cortexkit_causes::{Text, Value as Fact};
use serde_json::{json, Map, Value};

use super::{agent, computer, summary as title, HistoryNames};

pub(super) mod ended;
mod permission;
mod summary;

const EMPTY: Value = Value::Null;

type Entry = Map<String, Value>;

/// A phrase and its name slots. Match the text before name lookup against the
/// stored English before giving it the names: the summary may have been cut, and
/// a filed name can contain literal braces.
struct Spoken {
    words: Value,
    text: Spelling,
}

/// Only these spans came from a name placeholder. Text from the filer is never
/// scanned for one, even if it matches a placeholder in the same sentence.
#[derive(Default)]
struct Spelling {
    original: String,
    slots: Vec<(usize, usize, String)>,
}

impl Spelling {
    fn plain(text: impl Into<String>) -> Self {
        Self {
            original: text.into(),
            slots: Vec::new(),
        }
    }

    fn slot(original: String, name: &str) -> Self {
        Self {
            slots: vec![(0, original.len(), name.to_owned())],
            original,
        }
    }

    fn join(parts: impl IntoIterator<Item = Self>, separator: &str) -> Self {
        let mut together = Self::default();
        for (i, part) in parts.into_iter().enumerate() {
            if i != 0 {
                together.original.push_str(separator);
            }
            let offset = together.original.len();
            together.original.push_str(&part.original);
            together.slots.extend(
                part.slots
                    .into_iter()
                    .map(|(start, end, name)| (start + offset, end + offset, name)),
            );
        }
        together
    }

    /// Whether this English title is the whole text, or the text as `summary` cuts it:
    /// "Revoked · Read issues in…" or "Revoked · Read issues in… · and 3 more".
    fn is_title(&self, english: &str) -> bool {
        if english == self.original {
            return true;
        }
        let Some(place) = english.rfind('…') else {
            return false;
        };
        let after = &english[place + '…'.len_utf8()..];
        if after.is_empty() {
            return english == title::short(&self.original);
        }
        self.original
            .strip_suffix(after)
            .is_some_and(|start| english == title::short_with_suffix(start, after))
    }

    fn shown(&self, actual: &str) -> Option<String> {
        let (prefix, suffix) = if actual == self.original {
            (actual, "")
        } else {
            let place = actual.rfind('…')?;
            let (prefix, suffix) = actual.split_at(place);
            self.original.starts_with(prefix).then_some(())?;
            (prefix, suffix)
        };
        let mut shown = String::new();
        let mut last = 0;
        for (start, end, name) in &self.slots {
            if *end > prefix.len() {
                break;
            }
            shown.push_str(&prefix[last..*start]);
            shown.push_str(name);
            last = *end;
        }
        shown.push_str(&prefix[last..]);
        shown.push_str(suffix);
        Some(shown)
    }
}

impl Spoken {
    fn new(words: Value, text: impl Into<String>) -> Self {
        Self {
            words,
            text: Spelling::plain(text),
        }
    }

    fn phrase(code: &str, values: Value, text: impl Into<String>) -> Self {
        Self::new(phrase(code, values), text)
    }

    fn fixed(code: &str, text: &str) -> Self {
        Self::phrase(code, EMPTY, text)
    }

    fn spelled(code: &str, values: Value, text: Spelling) -> Self {
        Self {
            words: phrase(code, values),
            text,
        }
    }

    fn dots(parts: Vec<Self>) -> Option<Self> {
        if parts.len() == 1 {
            let mut only = parts.into_iter().next()?;
            if only.words.get("written").is_some() {
                only.words = json!("as_written");
            }
            return Some(only);
        }
        let (words, parts): (Vec<_>, Vec<_>) = parts
            .into_iter()
            .map(|part| (part.words, part.text))
            .unzip();
        Some(Self {
            words: json!({"join":"dots","of":words}),
            text: Spelling::join(parts, " · "),
        })
    }

    fn apply(self, actual: &Value, shown: &mut Value) -> Option<Value> {
        self.apply_with(actual, shown, checked)
    }

    fn apply_with(
        self,
        actual: &Value,
        shown: &mut Value,
        check: impl FnOnce(&Value) -> Option<Value>,
    ) -> Option<Value> {
        if actual.as_str()? != self.text.original {
            return None;
        }
        self.apply_checked(actual, shown, check)
    }

    /// The English title may be cut to one line. Its words still give the whole text,
    /// because the app knows how much room it has and every language needs another.
    fn apply_title(
        self,
        actual: &Value,
        shown: &mut Value,
        check: impl FnOnce(&Value) -> Option<Value>,
    ) -> Option<Value> {
        self.text.is_title(actual.as_str()?).then_some(())?;
        self.apply_checked(actual, shown, check)
    }

    fn apply_checked(
        self,
        actual: &Value,
        shown: &mut Value,
        check: impl FnOnce(&Value) -> Option<Value>,
    ) -> Option<Value> {
        let named = self.text.shown(actual.as_str()?)?;
        visible(&named).then_some(())?;
        let words = check(&self.words)?;
        *shown = named.into();
        Some(words)
    }
}

/// A card can omit the module it belongs to. History doesn't send the filing
/// principal, so carry the module on each of its phrases instead.
pub(super) fn attribute(words: &mut Value, requester: Option<&str>) {
    let Some(requester) = requester else { return };
    let module = requester.strip_prefix("reserved:").unwrap_or(requester);
    fn fill(value: &mut Value, module: &str) {
        match value {
            Value::Object(object) if object.get("code").is_some_and(Value::is_string) => {
                object.entry("module").or_insert_with(|| json!(module));
            }
            Value::Object(object) => object.values_mut().for_each(|value| fill(value, module)),
            Value::Array(values) => values.iter_mut().for_each(|value| fill(value, module)),
            _ => {}
        }
    }
    fill(words, module);
}

fn phrase(code: &str, values: Value) -> Value {
    if values.is_null() || values.as_object().is_some_and(Map::is_empty) {
        json!({"module":"cingulate", "code":code})
    } else {
        json!({"module":"cingulate", "code":code, "values":values})
    }
}

fn visible(text: &str) -> bool {
    // Older entries have already replaced hidden characters before storing them.
    !text.contains(REPLACEMENT) && !text.chars().any(is_sentence_hidden)
}

fn checked(words: &Value) -> Option<Value> {
    checked_text(words, false)
}

fn checked_text(words: &Value, unnamed_things: bool) -> Option<Value> {
    fn safe(text: &Text, unnamed_things: bool) -> bool {
        match text {
            Text::Phrase(phrase) => {
                phrase.module.is_some()
                    && phrase.values.values().all(|fact| match fact {
                        Fact::String(text) => visible(text),
                        Fact::Thing { id, name } => {
                            (!unnamed_things || visible(id))
                                && name.as_deref().map_or(unnamed_things, visible)
                        }
                        Fact::Names { names, .. } => names.iter().all(|name| visible(name)),
                        Fact::Quote { text, from } => {
                            visible(text) && from.as_deref().is_none_or(visible)
                        }
                        _ => true,
                    })
            }
            Text::Written(text) => visible(text),
            Text::Joined { join, of } => {
                join.known() && of.iter().all(|text| safe(text, unnamed_things))
            }
            _ => true,
        }
    }
    let text = Text::from_json(words).ok()?;
    (safe(&text, unnamed_things) && serde_json::to_value(text).ok()?.eq(words))
        .then(|| words.clone())
}

fn named(thing: &Value) -> Option<&str> {
    thing["name"].as_str().or_else(|| thing["id"].as_str())
}

fn named_thing(thing: &Value) -> Option<Value> {
    Some(json!({"id":thing["id"].as_str()?, "name":named(thing)?}))
}

fn computer_value<'a>(
    thing: &'a Value,
    known: &'a HistoryNames,
) -> Option<(Value, String, &'a str)> {
    let id = thing["id"].as_str()?;
    // A restore can retain the name of the source computer rather than a slot.
    let (original, name) = match thing["name"].as_str() {
        Some(retained) => (retained.to_owned(), retained),
        None => (computer(id), known.computers.get(id)?.as_str()),
    };
    Some((json!({"id":id,"name":name}), original, name))
}

pub(super) fn collect_named(
    said: &Value,
    agents: &mut BTreeSet<String>,
    computers: &mut BTreeSet<String>,
) {
    fn visit(value: &Value, agents: &mut BTreeSet<String>, computers: &mut BTreeSet<String>) {
        fn id(thing: &Value) -> Option<&str> {
            thing
                .get("id")?
                .as_str()
                .filter(|_| thing.get("name").is_none())
        }
        match value {
            Value::Object(object) => {
                for (key, member) in object {
                    match key.as_str() {
                        "fonso" => agents.extend(id(member).map(str::to_owned)),
                        "computer" => computers.extend(id(member).map(str::to_owned)),
                        "computers" => computers.extend(
                            member
                                .as_array()
                                .into_iter()
                                .flatten()
                                .filter_map(id)
                                .map(str::to_owned),
                        ),
                        _ => visit(member, agents, computers),
                    }
                }
            }
            Value::Array(values) => values
                .iter()
                .for_each(|value| visit(value, agents, computers)),
            _ => {}
        }
    }
    for member in ["summary", "details", "refused", "facts"] {
        visit(&said[member], agents, computers);
    }
}

/// A program row retains the name it had when answered, even if a later reader
/// cannot find the computer. Its id still lets the reader show a current name.
pub(super) fn program_computers(said: &Value) -> impl Iterator<Item = (&str, &str)> {
    ["details", "refused"]
        .into_iter()
        .flat_map(move |member| said[member].as_array().into_iter().flatten())
        .flat_map(|row| row["p"].as_array().into_iter().flatten())
        .filter(|phrase| phrase["c"] == "program_on")
        .filter_map(|phrase| {
            let computer = &phrase["v"]["computer"];
            Some((computer["id"].as_str()?, computer["name"].as_str()?))
        })
}

/// English still needs the name slots when some other field prevents translating
/// the entry. Resolve each independently, with the caller's English fallbacks.
pub(super) fn resolve(entry: &mut Entry, said: &Value, names: &HistoryNames) {
    let write = |field: &mut Value, spelling: Spelling| {
        if let Some(named) = field.as_str().and_then(|actual| spelling.shown(actual)) {
            *field = named.into();
        }
    };
    let lifted = entry.get("kind").and_then(Value::as_str) == Some("denial_lifted");
    if let Some(field) = entry.get_mut("summary") {
        if let Some(actual) = field.as_str() {
            if lifted {
                let part = &said["details"][0]["p"][0];
                let spelling = if said["summary"]["c"] == "history_denials_lifted" {
                    ended::lift_summary(&said["summary"]["v"], names).map(|spoken| spoken.text)
                } else {
                    lifted_name(actual, "Took back: \"", part, names)
                };
                if let Some(spelling) = spelling {
                    write(field, spelling);
                }
            } else if let Some(spoken) = summary::of(&said["summary"], said, actual, names) {
                write(field, spoken.text);
            }
        }
    }
    for member in ["details", "refused", "facts"] {
        let Some(rows) = entry.get_mut(member).and_then(Value::as_array_mut) else {
            continue;
        };
        for (index, row) in rows.iter_mut().enumerate() {
            let part = &said[member][index];
            if let Some(spoken) = row["label"]
                .as_str()
                .and_then(|label| permission::label(&part["l"], label, names))
            {
                write(&mut row["label"], spoken.text);
            }
            if lifted {
                if let Some(spelling) = row["value"]
                    .as_str()
                    .and_then(|line| lifted_name(line, "", &part["p"][0], names))
                {
                    write(&mut row["value"], spelling);
                }
            } else if let Some(spoken) = row["value"]
                .as_str()
                .and_then(|value| spoken_value(&part["p"], value, names))
            {
                write(&mut row["value"], spoken.text);
            }
        }
    }
}

fn lifted_name(
    actual: &str,
    prefix: &str,
    denial: &Value,
    names: &HistoryNames,
) -> Option<Spelling> {
    let holder = &denial["v"]["holder"];
    if denial["c"] != "denial" || holder["c"] != "holder_fonso" {
        return None;
    }
    let id = holder["v"]["fonso"]["id"].as_str()?;
    let token = agent(id);
    let rest = actual.strip_prefix(prefix)?.strip_prefix(&token)?;
    rest.starts_with(" may not ").then_some(())?;
    let name = names.agents.get(id).map_or(id, String::as_str);
    Some(Spelling::join(
        [
            Spelling::plain(prefix),
            Spelling::slot(token, name),
            Spelling::plain(rest),
        ],
        "",
    ))
}

/// The wording that an entry was stored with, of the two that it can have.
fn as_stored(stored: &str, now: String, before: String) -> String {
    if stored == before {
        before
    } else {
        now
    }
}

fn list(list: &Value) -> Option<Vec<&str>> {
    list.as_array()?.iter().map(Value::as_str).collect()
}

/// Several names as one value. A list value would be read with "and" before its last
/// name, but the entries are stored with commas alone, which every language can show.
fn listed(names: &[&str]) -> String {
    names.join(", ")
}

fn apply_filed(words: &Value, english: &Value) -> Option<Value> {
    let english = english.as_str()?;
    visible(english).then_some(())?;
    if words.is_null() && english.is_empty() {
        return Some(json!("as_written"));
    }
    checked(words)
}

/// Picked labels are flattened in card order on write. The projected `picks`
/// member is keyed for a live card, and its object order is not the card's order.
fn picks(card: &Value, english: &[Value]) -> Option<Vec<Value>> {
    let old;
    let rows = if let Some(rows) = card["history_picked"].as_array() {
        rows
    } else {
        old = card["picks"]
            .as_object()?
            .values()
            .flat_map(|section| {
                section["rows"]
                    .as_object()
                    .into_iter()
                    .flat_map(Map::values)
            })
            .map(|row| row["label"].clone())
            .collect::<Vec<_>>();
        if old.windows(2).any(|pair| pair[0] != pair[1]) {
            return None;
        }
        &old
    };
    if rows.len() != english.len() {
        return None;
    }
    rows.iter()
        .zip(english)
        .map(|(words, text)| apply_filed(words, text))
        .collect()
}

pub(super) fn of(
    before: &Entry,
    shown: &mut Entry,
    said: &Value,
    names: &HistoryNames,
) -> Option<Value> {
    let kind = before.get("kind")?.as_str()?;
    if said.is_null()
        || before.get("shortened") == Some(&Value::Bool(true))
        || kind == "macos_permission"
    {
        return None;
    }
    if matches!(
        kind,
        "permission_removed" | "denial_lifted" | "denial_given"
    ) || (kind == "permission_given" && said["summary"]["c"] == "history_allowed")
    {
        return ended::of(kind, before, shown, said, names);
    }
    let card = &said["card"];
    if matches!(
        kind,
        "consent" | "flow_install" | "flow_decision" | "package"
    ) && card.is_null()
    {
        return None;
    }
    let access = (kind == "tool_permission").then_some("reason");
    if access.is_some_and(|key| card[key].is_null()) {
        return None;
    }
    let mut translated = shown.clone();
    let before_summary = before.get("summary")?;
    let summary = if said["summary"].is_null() {
        (before.get("title")? == before_summary).then_some(())?;
        apply_filed(&card["title"], before_summary)?
    } else {
        summary::of(&said["summary"], said, before_summary.as_str()?, names)?.apply_title(
            before_summary,
            translated.get_mut("summary")?,
            checked,
        )?
    };
    let choice = before.get("choice")?;
    if let Some(label) = choice.get("label") {
        visible(label.as_str()?).then_some(())?;
    }
    let mut words = json!({"summary": summary, "choice":{"answer": answer(kind, choice, card)?}});
    for (field, filed_rows) in [
        ("details", &card["capabilities"]["rows"]),
        ("facts", &card["facts"]),
        ("refused", &EMPTY),
    ] {
        if let Some(rows) = before.get(field) {
            let rows = rows.as_array()?;
            let parts = said[field].as_array();
            if parts.is_some_and(|parts| parts.len() != rows.len()) {
                return None;
            }
            let translated = translated.get_mut(field)?.as_array_mut()?;
            let next = rows
                .iter()
                .zip(translated)
                .enumerate()
                .map(|(index, (row, shown))| {
                    let part = parts.and_then(|parts| parts.get(index)).unwrap_or(&EMPTY);
                    let filed = filed_rows.get(index).unwrap_or(&EMPTY);
                    if field == "facts" && kind == "grant" && part.is_null() && filed.is_null() {
                        return grant_fact(row);
                    }
                    let mut words = row_words(row, shown, part, filed, access, card, names)?;
                    if part["l"]["c"] == "holder_computer" {
                        if let Some(computer) = only_computer(&parts?[index..]) {
                            let (computer, _, name) = computer_value(computer, names)?;
                            visible(name).then_some(())?;
                            words["label"]["values"] = json!({"computer":computer});
                        }
                    }
                    Some(words)
                })
                .collect::<Option<Vec<_>>>()?;
            words[field] = json!(next);
        }
    }
    if let Some(picked) = before.get("picked") {
        words["picked"] = json!(picks(card, picked.as_array()?)?);
    }
    // A built-in card's title and prompt often repeat its summary. Only the
    // filed texts have independently supplied phrases for these members.
    for field in ["title", "prompt"] {
        if let Some(text) = before.get(field) {
            visible(text.as_str()?).then_some(())?;
            if let Some(filed) = card.get(field) {
                words[field] = apply_filed(filed, text)?;
            }
        }
    }
    if let Some(label) = before.get("target").and_then(|target| target.get("label")) {
        visible(label.as_str()?).then_some(())?;
        if let Some(filed) = card["target"].get("label") {
            words["target"] = json!({"label": apply_filed(filed, label)?});
        }
    }
    *shown = translated;
    Some(words)
}

/// The computer that the permission in the first of `rows` counts on, if it's one. The
/// computers of a permission stand in a row of their own, after its last row.
fn only_computer(rows: &[Value]) -> Option<&Value> {
    let computers = rows
        .iter()
        .filter_map(|row| row["p"].as_array())
        .flatten()
        .find(|phrase| phrase["c"] == "computers")?;
    match computers["v"]["computers"].as_array()?.as_slice() {
        [computer] => Some(computer),
        _ => None,
    }
}

fn grant_fact(row: &Value) -> Option<Value> {
    // The grant decoder writes these labels, not the filer. The right side
    // is just the action names, including on the copies on alternative cards.
    let code = match row["label"].as_str()? {
        "Can read" => "can_read_label",
        "Can change" => "can_change_label",
        "Can send" => "can_send_label",
        _ => return None,
    };
    Some(
        json!({"label":phrase(code, EMPTY), "value":apply_filed(&json!("as_written"), &row["value"])?}),
    )
}

fn row_words(
    row: &Value,
    shown: &mut Value,
    part: &Value,
    filed: &Value,
    access: Option<&str>,
    card: &Value,
    names: &HistoryNames,
) -> Option<Value> {
    let spelled = row["label"].as_str()?;
    let label = if let Some(phrase) = part.get("l") {
        permission::label(phrase, spelled, names)?.apply(&row["label"], &mut shown["label"])?
    } else if filed.is_null() && !part.is_null() {
        apply_filed(&json!("as_written"), &row["label"])?
    } else {
        apply_filed(&filed["label"], &row["label"])?
    };
    let value = if let Some(phrases) = part.get("p") {
        spoken_value(phrases, row["value"].as_str()?, names)?
            .apply(&row["value"], &mut shown["value"])?
    } else if part["l"]["c"] == "reason" && access.is_some() {
        apply_filed(&card[access?], &row["value"])?
    } else if !part.is_null() {
        apply_filed(&json!("as_written"), &row["value"])?
    } else {
        apply_filed(&filed["value"], &row["value"])?
    };
    Some(json!({"label":label, "value":value}))
}

fn spoken_value(phrases: &Value, english: &str, names: &HistoryNames) -> Option<Spoken> {
    let phrases = phrases.as_array()?;
    let signed_row = phrases.iter().any(|phrase| phrase["c"] == "subject");
    let parts = phrases
        .iter()
        .filter(|p| !(signed_row && p["c"] == "sign_in"))
        .map(|phrase| permission::value(phrase, english, names))
        .collect::<Option<Vec<_>>>()?;
    Spoken::dots(parts)
}

fn answer(kind: &str, choice: &Value, card: &Value) -> Option<Value> {
    let english = choice["answer"].as_str()?;
    if choice["effect"] == "choose" && kind != "config_plan" {
        return apply_filed(
            &card["options"][choice["id"].as_str()?]["label"],
            &choice["answer"],
        );
    }
    let code = match english {
        "Not allowed" => "answer_not_allowed",
        "Allowed in part" => "answer_in_part",
        "Allowed once" => "answer_once",
        "Allowed for an hour" => "answer_for_an_hour",
        "Allowed for a day" => "answer_for_a_day",
        "Allowed for this run" => "answer_for_this_run",
        "Allowed for this task" => "answer_for_this_task",
        "Allowed for this worker" => "answer_for_this_worker",
        "Always allowed" => "answer_always",
        "Allowed" => "answer_allowed",
        "Deleted" => "answer_deleted",
        "Revoked" => "answer_revoked",
        "Removed" => "answer_removed",
        "Allowed again" => "answer_allowed_again",
        _ => return None,
    };
    Some(phrase(code, EMPTY))
}
