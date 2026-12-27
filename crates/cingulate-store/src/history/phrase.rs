//! The facts behind the English of an entry, stored beside it as `said`. The entry
//! outlives the card, so nobody could find these facts out later to say the same in
//! another language.
//!
//! Every text that Approvals composes has a phrase: a code and its values. The codes
//! are stored, so a code never changes its meaning; another sentence gets another code.
use cingulate_decode::words::{card_phrase, Text};
use serde::{Serialize, Serializer};
use serde_json::{json, Value};

use super::{line, Entry, Pair};

/// One phrase: `c` is its code, `v` its values. A Fonso or a computer is a value with
/// its id alone; its name is looked up when the entry is read, as in the English.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct Phrase {
    c: &'static str,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "history_values"
    )]
    v: Option<Value>,
}

impl Phrase {
    pub(crate) fn new(code: &'static str) -> Self {
        Self { c: code, v: None }
    }

    pub(crate) fn with(code: &'static str, values: Value) -> Self {
        Self {
            c: code,
            v: Some(values),
        }
    }

    pub(crate) fn for_card(&self) -> Option<Value> {
        card_phrase(self.c, self.v.clone())
    }
}

fn history_values<S: Serializer>(values: &Option<Value>, serializer: S) -> Result<S::Ok, S::Error> {
    values.clone().map(clean).serialize(serializer)
}

// The values are names and other single-line fields, not display sentences.
fn clean(value: Value) -> Value {
    match value {
        Value::String(text) => line(&text).into(),
        Value::Array(values) => values.into_iter().map(clean).collect(),
        Value::Object(values) => values
            .into_iter()
            .map(|(key, value)| (key, clean(value)))
            .collect(),
        other => other,
    }
}

/// Something with an id, and with a name where one is known.
pub(super) fn thing(id: &str, name: Option<&str>) -> Value {
    match name {
        Some(name) => json!({"id": id, "name": name}),
        None => json!({"id": id}),
    }
}

/// The phrases of one line of an entry. Without `l`, its label is a name or somebody
/// else's words, and without `p` its value is. Those are the same in every language.
#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct Line {
    /// What the label says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) l: Option<Phrase>,
    /// What the value says, in the order in which the English says it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) p: Vec<Phrase>,
    /// The display text supplied by the module that kept a permission.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) filed: Option<Value>,
}

impl Line {
    fn is_empty(&self) -> bool {
        self.l.is_none() && self.p.is_empty() && self.filed.is_none()
    }
}

/// The one line for a list. It has no phrase where it's the card's own title.
pub(super) type Summary = Text<Phrase>;

/// The member `said`. Each list has one item for each line of the entry's list with
/// the same name, or is left out if none of them has a phrase.
#[derive(Serialize)]
pub(super) struct Said<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    summary: Option<&'a Phrase>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    details: Vec<&'a Line>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    refused: Vec<&'a Line>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    facts: Vec<&'a Line>,
    #[serde(skip_serializing_if = "Option::is_none")]
    card: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject_label: Option<&'a Phrase>,
}

impl<'a> Said<'a> {
    pub(super) fn of(entry: &'a Entry, keep_card: bool) -> Option<Self> {
        fn lines(pairs: &[Pair]) -> Vec<&Line> {
            if pairs.iter().any(|pair| !pair.phrases.is_empty()) {
                pairs.iter().map(|pair| &pair.phrases).collect()
            } else {
                Vec::new()
            }
        }
        let said = Self {
            summary: entry.summary.phrase.as_ref(),
            details: lines(&entry.details),
            refused: lines(&entry.refused),
            facts: lines(&entry.facts),
            card: entry.card_words.as_ref().filter(|_| keep_card),
            subject_label: entry
                .subject
                .as_ref()
                .and_then(|who| who.label_phrase.as_ref()),
        };
        (said.summary.is_some()
            || !said.details.is_empty()
            || !said.refused.is_empty()
            || !said.facts.is_empty()
            || said.card.is_some()
            || said.subject_label.is_some())
        .then_some(said)
    }
}
