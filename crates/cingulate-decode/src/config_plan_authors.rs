//! Display text beside a settings plan, not part of what the person signs.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    config_plan::ConfigChange, flow_card_structure::present,
    hidden_characters::replace_sentence_hidden, sign_in::valid_agent_id, Refusal,
};

pub(crate) const CHANGED_BY: &str = "changed_by";
pub(crate) const ANSWER_WORDS: &str = "answer_words";
pub(crate) const DECLINE_DOES: &str = "decline_does";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConfigChangedBy {
    pub module_id: String,
    pub path: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub project_id: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub authors: Option<Vec<ConfigAuthor>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub others: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConfigAuthor {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub agent_id: Option<String>,
    pub by: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub worker: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConfigAnswerWords {
    pub approve: String,
    pub decline: String,
    pub note: String,
}

impl ConfigAnswerWords {
    pub fn label(&self, choice: &str) -> Option<&str> {
        match choice {
            "approve" => Some(&self.approve),
            "decline" => Some(&self.decline),
            _ => None,
        }
    }
}

pub(crate) fn refuse_on_other_kinds(body: &Value) -> Result<(), Refusal> {
    if body.get("kind").and_then(Value::as_str) != Some("config_plan") {
        for field in [CHANGED_BY, ANSWER_WORDS, DECLINE_DOES] {
            if body.get(field).is_some() {
                return Err(Refusal::invalid(format!(
                    "{field} is only valid for config_plan cards"
                )));
            }
        }
    }
    Ok(())
}

pub(crate) fn changed_by(
    list: Value,
    changes: &[ConfigChange],
) -> Result<Vec<ConfigChangedBy>, Refusal> {
    let Value::Array(list) = list else {
        return Err(Refusal::invalid("changed_by must be an array"));
    };
    if list.is_empty() {
        return Err(Refusal::invalid("changed_by must have at least one row"));
    }
    let mut seen = HashSet::new();
    let mut rows = Vec::new();
    for (index, row) in list.into_iter().enumerate() {
        let at = format!("changed_by[{index}]");
        // Serde also accepts arrays in place of structs, but the filing uses objects.
        let mut row: ConfigChangedBy = Some(row)
            .filter(Value::is_object)
            .filter(|row| {
                row["authors"]
                    .as_array()
                    .is_none_or(|authors| authors.iter().all(Value::is_object))
            })
            .and_then(|row| serde_json::from_value(row).ok())
            .ok_or_else(|| Refusal::invalid(format!("{at} has invalid members")))?;
        let Some(place) = changes.iter().position(|change| {
            row.module_id == change.module_id
                && row.path == change.path
                && row.project_id == change.project_id
        }) else {
            return Err(Refusal::invalid(format!(
                "{at} must name a change in config_plan.changes"
            )));
        };
        if !seen.insert(place) {
            return Err(Refusal::invalid(format!(
                "{at} names a change already in changed_by"
            )));
        }
        if row.others == Some(false) {
            return Err(Refusal::invalid(format!(
                "{at}.others must be true when present"
            )));
        }
        if let Some(authors) = &mut row.authors {
            if !(1..=4).contains(&authors.len()) {
                return Err(Refusal::invalid(format!(
                    "{at}.authors must have 1 to 4 entries"
                )));
            }
            for (index, author) in authors.iter_mut().enumerate() {
                author.check(&format!("{at}.authors[{index}]"))?;
            }
        } else if row.others.is_none() {
            return Err(Refusal::invalid(format!(
                "{at} must have authors or others: true"
            )));
        }
        rows.push(row);
    }
    Ok(rows)
}

impl ConfigAuthor {
    fn check(&mut self, at: &str) -> Result<(), Refusal> {
        if self
            .agent_id
            .as_deref()
            .is_some_and(|id| !valid_agent_id(id))
        {
            return Err(Refusal::invalid(format!(
                "{at}.agent_id must be 1 to 128 letters, digits, _ or -"
            )));
        }
        if !(1..=32).contains(&self.by.len())
            || !self.by.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        {
            return Err(Refusal::invalid(format!(
                "{at}.by must be 1 to 32 lowercase letters or _"
            )));
        }
        if self.worker == Some(false) {
            return Err(Refusal::invalid(format!(
                "{at}.worker must be true when present"
            )));
        }
        if let Some(text) = &mut self.description {
            check_text(text, 200, &format!("{at}.description"))?;
        }
        Ok(())
    }
}

pub(crate) fn answer_words(value: Value) -> Result<ConfigAnswerWords, Refusal> {
    let mut words: ConfigAnswerWords = Some(value)
        .filter(Value::is_object)
        .and_then(|value| serde_json::from_value(value).ok())
        .ok_or_else(|| {
            Refusal::invalid(
                "answer_words must have the strings approve, decline and note, and nothing else",
            )
        })?;
    check_text(&mut words.approve, 40, "answer_words.approve")?;
    check_text(&mut words.decline, 40, "answer_words.decline")?;
    check_text(&mut words.note, 240, "answer_words.note")?;
    Ok(words)
}

pub(crate) fn decline_does(value: Value) -> Result<String, Refusal> {
    match value {
        Value::String(code)
            if code.len() <= 32
                && code.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                && code
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') =>
        {
            Ok(code)
        }
        _ => Err(Refusal::invalid(
            "decline_does must be 1 to 32 lowercase letters, digits or _, starting with a letter",
        )),
    }
}

fn check_text(text: &mut String, max: usize, at: &str) -> Result<(), Refusal> {
    if !(1..=max).contains(&text.chars().count())
        || text
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return Err(Refusal::invalid(format!(
            "{at} must be 1 to {max} characters, without control characters or line breaks"
        )));
    }
    *text = replace_sentence_hidden(text);
    Ok(())
}
