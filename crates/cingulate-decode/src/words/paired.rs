use cortexkit_causes::MAX_VALUE_TEXT_CHARS;
use serde::Serialize;
use serde_json::{json, Value};

use crate::hidden_characters::replace_sentence_hidden;

/// English paired with its phrase. History keeps the English when serializing
/// the text itself and writes its phrase separately.
#[derive(Debug, Clone, Serialize)]
#[serde(transparent)]
pub struct Text<P> {
    pub text: String,
    #[serde(skip)]
    pub phrase: Option<P>,
}

impl<P> Default for Text<P> {
    fn default() -> Self {
        Self::new(String::new(), None)
    }
}

impl<P> Text<P> {
    pub fn new(text: impl Into<String>, phrase: impl Into<Option<P>>) -> Self {
        Self {
            text: text.into(),
            phrase: phrase.into(),
        }
    }
}

pub type CardText = Text<Value>;

impl CardText {
    pub fn fixed(text: &'static str, code: &'static str) -> Self {
        Self::new(text, card_phrase(code, None))
    }

    pub fn with(text: impl Into<String>, code: &'static str, values: Value) -> Self {
        Self::new(text, card_phrase(code, Some(values)))
    }
}

/// Check the original spelling, before display replacement can hide a line break.
fn name_fits(text: &str) -> bool {
    text.chars().count() <= MAX_VALUE_TEXT_CHARS
        && !text.contains([
            '\n', '\r', '\x0b', '\x0c', '\u{0085}', '\u{2028}', '\u{2029}',
        ])
}

pub fn card_phrase(code: &'static str, values: Option<Value>) -> Option<Value> {
    fn clean(value: &mut Value) -> bool {
        match value {
            Value::String(text) if name_fits(text) => {
                *text = replace_sentence_hidden(text);
                true
            }
            Value::String(_) => false,
            Value::Array(values) => values.iter_mut().all(clean),
            Value::Object(values) => values.values_mut().all(clean),
            _ => true,
        }
    }
    let mut phrase = json!({"code":code,"module":"cingulate"});
    if let Some(mut values) = values {
        if !clean(&mut values) {
            return None;
        }
        phrase["values"] = values;
    }
    Some(phrase)
}
