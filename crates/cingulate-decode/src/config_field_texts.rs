//! What a settings card says in words about each change of its plan.
//!
//! The person reads these rows and signs the plan, which doesn't cover them. So a
//! row counts only for the change at the same place in `config_plan.changes`, and
//! one that names anything else refuses the whole filing.

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;

use crate::{
    config_plan::ConfigChange, flow_card_structure::present,
    hidden_characters::replace_sentence_hidden, Refusal,
};

pub(crate) const FIELD_TEXTS: &str = "field_texts";
pub(crate) const FIELD_DIRECTIONS: &str = "field_directions";

const MAX_TEXT_CHARS: usize = 120;
const MAX_DIRECTION_BYTES: usize = 32;

/// The names of a changed setting and of its module, and both values as the
/// settings page writes them.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConfigFieldText {
    pub module_id: String,
    pub module_name: String,
    pub path: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub project_id: Option<String>,
    pub title: String,
    pub from: String,
    pub to: String,
}

/// Whether a change loosens or tightens something. The words are open: an app
/// treats one that it doesn't know as `unknown`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConfigFieldDirection {
    pub module_id: String,
    pub path: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub project_id: Option<String>,
    pub direction: String,
}

/// The change that a row belongs to: module, path and project.
type Place<'a> = (&'a str, &'a str, Option<&'a str>);

trait Row: DeserializeOwned {
    const LIST: &'static str;
    /// For the refusal of a row that has other members.
    const MEMBERS: &'static str;
    fn place(&self) -> Place<'_>;
    /// Check the texts. `row` is how a refusal names this row.
    fn check(&self, row: &str) -> Result<(), Refusal>;
}

impl Row for ConfigFieldText {
    const LIST: &'static str = FIELD_TEXTS;
    const MEMBERS: &'static str = "module_id, module_name, path, title, from, to";

    fn place(&self) -> Place<'_> {
        (&self.module_id, &self.path, self.project_id.as_deref())
    }

    fn check(&self, row: &str) -> Result<(), Refusal> {
        for (member, text) in [("module_name", &self.module_name), ("title", &self.title)] {
            if text.trim().is_empty() || !fits(text) {
                return Err(Refusal::invalid(format!(
                    "{row}.{member} must be 1 to {MAX_TEXT_CHARS} characters, not blank, without control characters or line breaks"
                )));
            }
        }
        for (member, text) in [("from", &self.from), ("to", &self.to)] {
            if !fits(text) {
                return Err(Refusal::invalid(format!(
                    "{row}.{member} must be at most {MAX_TEXT_CHARS} characters, without control characters or line breaks"
                )));
            }
        }
        Ok(())
    }
}

impl Row for ConfigFieldDirection {
    const LIST: &'static str = FIELD_DIRECTIONS;
    const MEMBERS: &'static str = "module_id, path, direction";

    fn place(&self) -> Place<'_> {
        (&self.module_id, &self.path, self.project_id.as_deref())
    }

    fn check(&self, row: &str) -> Result<(), Refusal> {
        let word = self.direction.as_bytes();
        if !(1..=MAX_DIRECTION_BYTES).contains(&word.len())
            || !word.iter().all(|b| b.is_ascii_lowercase() || *b == b'_')
        {
            return Err(Refusal::invalid(format!(
                "{row}.direction must be 1 to {MAX_DIRECTION_BYTES} lowercase letters or _"
            )));
        }
        Ok(())
    }
}

fn fits(text: &str) -> bool {
    text.chars().count() <= MAX_TEXT_CHARS
        && !text
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
}

/// Refuse both lists on every other kind of card, before that kind's own checks.
pub(crate) fn refuse_on_other_kinds(body: &Value) -> Result<(), Refusal> {
    if body.get("kind").and_then(Value::as_str) == Some("config_plan") {
        return Ok(());
    }
    for list in [FIELD_TEXTS, FIELD_DIRECTIONS] {
        if body.get(list).is_some() {
            return Err(Refusal::invalid(format!(
                "{list} is only valid for config_plan cards"
            )));
        }
    }
    Ok(())
}

/// Read `field_texts`. The checks see the texts as filed, because the
/// replacement character can take more room than the hidden one.
pub(crate) fn texts(
    list: Value,
    changes: &[ConfigChange],
) -> Result<Vec<ConfigFieldText>, Refusal> {
    let mut rows: Vec<ConfigFieldText> = rows(list, changes)?;
    for row in &mut rows {
        for text in [
            &mut row.module_name,
            &mut row.title,
            &mut row.from,
            &mut row.to,
        ] {
            *text = replace_sentence_hidden(text);
        }
    }
    Ok(rows)
}

/// Read `field_directions`.
pub(crate) fn directions(
    list: Value,
    changes: &[ConfigChange],
) -> Result<Vec<ConfigFieldDirection>, Refusal> {
    rows(list, changes)
}

/// Read one row for each change, in the order of the changes. A refusal names the
/// row by its index only: what stands in a row may not reach a log.
fn rows<T: Row>(list: Value, changes: &[ConfigChange]) -> Result<Vec<T>, Refusal> {
    let name = T::LIST;
    let Value::Array(list) = list else {
        return Err(Refusal::invalid(format!("{name} must be an array")));
    };
    let mut rows = Vec::with_capacity(changes.len());
    for (index, row) in list.into_iter().enumerate() {
        let Some(change) = changes.get(index) else {
            return Err(Refusal::invalid(format!(
                "{name}[{index}] has no row in config_plan.changes"
            )));
        };
        // Serde would also read an array as the row's members in their order.
        let row = Some(row)
            .filter(Value::is_object)
            .and_then(|row| serde_json::from_value::<T>(row).ok())
            .ok_or_else(|| {
                Refusal::invalid(format!(
                    "{name}[{index}] must have the strings {} and optionally project_id, and nothing else",
                    T::MEMBERS
                ))
            })?;
        let place: Place<'_> = (
            &change.module_id,
            &change.path,
            change.project_id.as_deref(),
        );
        if row.place() != place {
            return Err(Refusal::invalid(format!(
                "{name}[{index}] must have the module_id, path and project_id of config_plan.changes[{index}]"
            )));
        }
        row.check(&format!("{name}[{index}]"))?;
        rows.push(row);
    }
    if rows.len() < changes.len() {
        return Err(Refusal::invalid(format!(
            "{name}[{}] is missing: every row of config_plan.changes needs one",
            rows.len()
        )));
    }
    Ok(rows)
}
