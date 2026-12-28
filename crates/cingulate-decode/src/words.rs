//! Coverage of the display text that a service files with a card. The same
//! text paths are used to keep `words` in step with what an app receives.

use serde_json::{json, Map, Value};

use crate::{ConsentRequest, Refusal, TransientPreview};

mod text;
use text::phrase;
pub(crate) use text::text;

mod paired;
pub use paired::{card_phrase, CardText, Text};

const MAX_BYTES: usize = 262_144;

pub(crate) fn take(body: &mut Value) -> Result<Option<Value>, Refusal> {
    take_for(
        body,
        &["consent", "flow_install", "flow_decision", "package"],
    )
}

pub(crate) fn take_permission(body: &mut Value) -> Result<Option<Value>, Refusal> {
    take_for(body, &["tool_permission", "macos_permission"])
}

fn take_for(body: &mut Value, kinds: &[&str]) -> Result<Option<Value>, Refusal> {
    let Some(words) = body.as_object_mut().and_then(|body| body.remove("words")) else {
        return Ok(None);
    };
    if !body["kind"]
        .as_str()
        .is_some_and(|kind| kinds.contains(&kind))
    {
        return Err(Refusal::invalid(
            "words is not allowed on this kind of card",
        ));
    }
    if !words.is_object() {
        return Err(Refusal::invalid("words must be an object"));
    }
    if words.to_string().len() > MAX_BYTES {
        return Err(Refusal::invalid("words exceeds 262144 bytes"));
    }
    Ok(Some(words))
}

pub(crate) fn decode(
    request: &ConsentRequest,
    transient: Option<&TransientPreview>,
    words: Value,
) -> Result<Value, Refusal> {
    let mut card = serde_json::to_value(request).expect("card serialization");
    if let Some(preview) = transient {
        card["transient_preview"] = json!({"label": preview.label});
    }
    checked(&text_shape(&card), words)
}

pub(crate) fn decode_permission(
    detail: (&str, &str),
    no_answer: Option<&str>,
    words: Value,
) -> Result<Value, Refusal> {
    let shape: Map<_, _> = [Some(detail), no_answer.map(|text| ("no_answer", text))]
        .into_iter()
        .flatten()
        .filter(|(_, text)| !text.is_empty())
        .map(|(key, _)| (key.to_owned(), Value::Bool(true)))
        .collect();
    checked(&Value::Object(shape), words)
}

fn checked(shape: &Value, mut words: Value) -> Result<Value, Refusal> {
    check_coverage(shape, Some(&mut words), "words")?;
    Ok(words)
}

/// A card with just the service's text paths, using `words` names rather than
/// wire names. A boolean marks a text (required if nonempty) and null marks
/// optional preview notes. Array boundaries also matter, especially for facts.
fn text_shape(card: &Value) -> Value {
    let mut texts = members(card, &["title", "prompt", "no_answer"]);
    if let Some(note) = card.get("commandNote").and_then(Value::as_str) {
        texts.insert("command_note".into(), (!note.is_empty()).into());
    }
    if let Some(text) = card.get("noAnswer").and_then(Value::as_str) {
        texts.insert("no_answer".into(), (!text.is_empty()).into());
    }
    for (name, camel) in [
        ("target", "target"),
        ("preview", "preview"),
        ("transient_preview", "transientPreview"),
        ("sign_in", "signIn"),
        ("explanation", "explanation"),
        ("changes", "changes"),
    ] {
        if let Some(object) = card
            .get(name)
            .or_else(|| card.get(camel))
            .filter(|v| v.is_object())
        {
            texts.insert(name.into(), Value::Object(members(object, &["label"])));
        }
    }
    if texts.contains_key("preview") || texts.contains_key("transient_preview") {
        // Unlike the other entries, preview notes have no matching English text.
        texts.insert("preview_notes".into(), Value::Null);
    }
    if let Some(facts) = card.get("facts").and_then(Value::as_array) {
        texts.insert("facts".into(), rows(facts, &["label", "value"]));
    }
    for (name, fields) in [
        ("options", &["label", "detail", "local_label"][..]),
        ("inputs", &["label"][..]),
    ] {
        if let Some(list) = card.get(name).and_then(Value::as_array) {
            texts.insert(name.into(), keyed(list, "id", |item| members(item, fields)));
        }
    }
    if let Some(sections) = card
        .get("card_picks")
        .or_else(|| card.get("cardPicks"))
        .and_then(|picks| picks.get("sections"))
        .and_then(Value::as_array)
    {
        texts.insert(
            "picks".into(),
            keyed(sections, "key", |section| {
                let mut fields = members(section, &["label", "item_noun"]);
                if let Some(noun) = section.get("itemNoun").and_then(Value::as_str) {
                    fields.insert("item_noun".into(), (!noun.is_empty()).into());
                }
                if let Some(options) = section.get("options").and_then(Value::as_array) {
                    fields.insert(
                        "rows".into(),
                        keyed(options, "id", |row| {
                            members(row, &["label", "name", "detail"])
                        }),
                    );
                }
                fields
            }),
        );
    }
    if let Some(warnings) = card.get("warnings").and_then(Value::as_array) {
        texts.insert("warnings".into(), text_list(warnings));
    }
    for (name, fields, row_fields) in [
        (
            "comparison",
            &["against", "note"][..],
            &["label", "before", "after"][..],
        ),
        ("capabilities", &[][..], &["label", "value"][..]),
    ] {
        if let Some(value) = card.get(name).filter(|v| v.is_object()) {
            let mut object = members(value, fields);
            if let Some(list) = value.get("rows").and_then(Value::as_array) {
                object.insert("rows".into(), rows(list, row_fields));
            }
            texts.insert(name.into(), Value::Object(object));
        }
    }
    if let Some(dry_run) = card.get("dry_run_text").or_else(|| card.get("dryRunText")) {
        let mut object = members(dry_run, &["summary"]);
        for field in ["would", "problems"] {
            if let Some(list) = dry_run.get(field).and_then(Value::as_array) {
                object.insert(field.into(), text_list(list));
            }
        }
        texts.insert("dry_run_text".into(), Value::Object(object));
    }
    Value::Object(texts)
}

fn members(object: &Value, fields: &[&str]) -> Map<String, Value> {
    fields
        .iter()
        .filter_map(|&key| Some((key.into(), (!object.get(key)?.as_str()?.is_empty()).into())))
        .collect()
}

fn text_list(list: &[Value]) -> Value {
    Value::Array(
        list.iter()
            .map(|text| text.as_str().is_some_and(|s| !s.is_empty()).into())
            .collect(),
    )
}

fn rows(list: &[Value], fields: &[&str]) -> Value {
    Value::Array(
        list.iter()
            .map(|row| Value::Object(members(row, fields)))
            .collect(),
    )
}

fn keyed(list: &[Value], id: &str, fields: impl Fn(&Value) -> Map<String, Value>) -> Value {
    Value::Object(
        list.iter()
            .filter_map(|item| Some((item.get(id)?.as_str()?.into(), Value::Object(fields(item)))))
            .collect(),
    )
}

fn incomplete(path: &str) -> Refusal {
    Refusal::invalid(format!("{path} does not match the card's texts")).reason("words_incomplete")
}

fn invalid(path: &str) -> Refusal {
    Refusal::invalid(format!("{path} is invalid"))
}

fn member_path(path: &str, key: &str) -> String {
    if key
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
    {
        format!("{path}.{key}")
    } else {
        format!("{path}[{key:?}]")
    }
}

fn check_coverage(shape: &Value, words: Option<&mut Value>, path: &str) -> Result<(), Refusal> {
    match (shape, words) {
        (Value::Object(expected), words) => {
            let mut actual = match words {
                Some(value) => Some(value.as_object_mut().ok_or_else(|| invalid(path))?),
                None => None,
            };
            for (key, shape) in expected {
                check_coverage(
                    shape,
                    actual.as_deref_mut().and_then(|words| words.get_mut(key)),
                    &member_path(path, key),
                )?;
            }
            if let Some(key) =
                actual.and_then(|words| words.keys().find(|key| !expected.contains_key(*key)))
            {
                return Err(incomplete(&member_path(path, key)));
            }
        }
        (Value::Array(expected), words) => {
            let mut actual = match words {
                Some(value) => Some(value.as_array_mut().ok_or_else(|| invalid(path))?),
                None => None,
            };
            for (index, shape) in expected.iter().enumerate() {
                check_coverage(
                    shape,
                    actual.as_deref_mut().and_then(|list| list.get_mut(index)),
                    &format!("{path}[{index}]"),
                )?;
            }
            if let Some(len) = actual
                .map(|list| list.len())
                .filter(|&len| len != expected.len())
            {
                return Err(incomplete(&format!("{path}[{}]", len.min(expected.len()))));
            }
        }
        (Value::Bool(_), Some(words)) => text(words, path)?,
        (Value::Bool(true), None) => return Err(incomplete(path)),
        (Value::Null, Some(words)) => {
            let phrases = words
                .as_array_mut()
                .filter(|list| (1..=8).contains(&list.len()))
                .ok_or_else(|| invalid(path))?;
            for (index, phrase_words) in phrases.iter_mut().enumerate() {
                phrase(phrase_words, &format!("{path}[{index}]"))?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Keep only the words that have a home in the finished card. A local option
/// label can have different facts even when its English is spelled the same.
pub fn project(card: &mut Value, words: &Value, use_local_label: impl Fn(&str) -> bool) {
    let shape = text_shape(card);
    let mut words = words.clone();
    if let Some(options) = words.get_mut("options").and_then(Value::as_object_mut) {
        for (id, option) in options {
            if use_local_label(id) {
                if let Some(label) = option.get("local_label").cloned() {
                    option["label"] = label;
                }
            }
        }
    }
    keep_visible(&shape, &mut words);
    if covers(&shape, Some(&words)) {
        card["words"] = words;
    } else if let Some(card) = card.as_object_mut() {
        card.remove("words");
    }
}

/// Attach our own phrases only when all visible texts have valid words. Like
/// filed words, they cannot include a choice that this app wasn't offered.
pub fn project_generated(card: &mut Value, mut words: Value) {
    let shape = text_shape(card);
    keep_visible(&shape, &mut words);
    if words.to_string().len() <= MAX_BYTES
        && check_coverage(&shape, Some(&mut words), "words").is_ok()
    {
        card["words"] = words;
    } else if let Some(card) = card.as_object_mut() {
        card.remove("words");
    }
}

fn keep_visible(shape: &Value, words: &mut Value) {
    match (shape, words) {
        (Value::Object(expected), Value::Object(actual)) => actual.retain(|key, words| {
            if let Some(shape) = expected.get(key) {
                keep_visible(shape, words);
                true
            } else {
                false
            }
        }),
        (Value::Array(expected), Value::Array(actual)) => {
            actual.truncate(expected.len());
            for (shape, words) in expected.iter().zip(actual) {
                keep_visible(shape, words);
            }
        }
        _ => {}
    }
}

fn covers(shape: &Value, words: Option<&Value>) -> bool {
    match shape {
        Value::Object(object) => object
            .iter()
            .all(|(key, child)| covers(child, words.and_then(|words| words.get(key)))),
        Value::Array(items) => items
            .iter()
            .enumerate()
            .all(|(index, child)| covers(child, words.and_then(|words| words.get(index)))),
        Value::Bool(true) => words.is_some(),
        _ => true,
    }
}
