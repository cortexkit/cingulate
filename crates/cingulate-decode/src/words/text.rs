use cortexkit_causes::{Phrase, Text, Value as Fact};
use serde_json::Value;

use super::invalid;
use crate::{hidden_characters::replace_sentence_hidden, Refusal};

/// Read one text of `words`, and write it back without hidden characters in
/// what the app can show from it.
pub(crate) fn text(value: &mut Value, path: &str) -> Result<(), Refusal> {
    let mut text = Text::from_json(value).map_err(|_| invalid(path))?;
    let read = written(&text);
    // The shared reader passes over members that it doesn't know and over an
    // unknown join. Here they are refused, so that a misspelt one is noticed.
    without_empty_values(value);
    if read != *value || !known_joins(&text) {
        return Err(invalid(path));
    }
    clean(&mut text);
    *value = written(&text);
    Ok(())
}

pub(super) fn phrase(value: &mut Value, path: &str) -> Result<(), Refusal> {
    if value.get("code").is_none() {
        return Err(invalid(path));
    }
    text(value, path)
}

fn written(text: &Text) -> Value {
    serde_json::to_value(text).expect("text serialization")
}

fn without_empty_values(value: &mut Value) {
    if let Some(parts) = value.get_mut("of").and_then(Value::as_array_mut) {
        parts.iter_mut().for_each(without_empty_values);
    } else if value["values"] == Value::Object(Default::default()) {
        value.as_object_mut().expect("phrase").remove("values");
    }
}

fn known_joins(text: &Text) -> bool {
    match text {
        Text::Joined { join, of } => join.known() && of.iter().all(known_joins),
        _ => true,
    }
}

fn clean(text: &mut Text) {
    match text {
        Text::Phrase(phrase) => clean_phrase(phrase),
        Text::Written(written) => *written = replace_sentence_hidden(written),
        Text::Joined { of, .. } => of.iter_mut().for_each(clean),
        _ => {}
    }
}

fn clean_phrase(phrase: &mut Phrase) {
    let clean = |text: &mut String| *text = replace_sentence_hidden(text);
    for value in phrase.values.values_mut() {
        match value {
            Fact::String(text) => clean(text),
            Fact::Thing { name, .. } => name.iter_mut().for_each(clean),
            Fact::Names { names, .. } => names.iter_mut().for_each(clean),
            Fact::Quote { text, from } => {
                clean(text);
                from.iter_mut().for_each(clean);
            }
            _ => {}
        }
    }
}
