use cortexkit_causes::{Cause, Value as CauseValue, MAX_VALUE_TEXT_CHARS};
use serde_json::Value;

use crate::{hidden_characters::replace_sentence_hidden, Refusal};

use super::{invalid, member_path};

pub(super) fn text(value: &mut Value, path: &str, depth: usize) -> Result<(), Refusal> {
    if depth == 0 && value.as_str() == Some("as_written") {
        return Ok(());
    }
    let object = value.as_object_mut().ok_or_else(|| invalid(path))?;
    if object.contains_key("join") {
        if object.len() != 2 || !object.contains_key("of") || depth >= 2 {
            return Err(invalid(path));
        }
        if !matches!(
            object["join"].as_str(),
            Some("sentences" | "paragraphs" | "dots" | "commas" | "semicolons" | "lines")
        ) {
            return Err(invalid(&format!("{path}.join")));
        }
        let parts = object
            .get_mut("of")
            .and_then(Value::as_array_mut)
            .filter(|parts| (1..=32).contains(&parts.len()))
            .ok_or_else(|| invalid(&format!("{path}.of")))?;
        for (index, part) in parts.iter_mut().enumerate() {
            text(part, &format!("{path}.of[{index}]"), depth + 1)?;
        }
    } else if depth > 0 && object.len() == 1 && object.contains_key("written") {
        let path = format!("{path}.written");
        let written = object.get_mut("written").ok_or_else(|| invalid(&path))?;
        let text = written
            .as_str()
            .filter(|s| {
                !s.is_empty()
                    && s.chars().count() <= MAX_VALUE_TEXT_CHARS
                    && !s.chars().any(char::is_control)
            })
            .ok_or_else(|| invalid(&path))?;
        *written = replace_sentence_hidden(text).into();
    } else {
        phrase(value, path)?;
    }
    Ok(())
}

pub(super) fn phrase(value: &mut Value, path: &str) -> Result<(), Refusal> {
    let object = value.as_object_mut().ok_or_else(|| invalid(path))?;
    if object
        .keys()
        .any(|k| !matches!(k.as_str(), "code" | "module" | "values"))
    {
        return Err(invalid(path));
    }
    let code = object
        .get("code")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid(&format!("{path}.code")))?;
    let mut cause = Cause::new(code, "other");
    if let Some(module) = object.get("module") {
        cause.module = Some(
            module
                .as_str()
                .ok_or_else(|| invalid(&format!("{path}.module")))?
                .into(),
        );
    }
    if let Some(values) = object.get("values") {
        let values = values
            .as_object()
            .ok_or_else(|| invalid(&format!("{path}.values")))?;
        for (key, value) in values {
            let value = CauseValue::from_json(value);
            if matches!(value, CauseValue::Thing { name: None, .. }) {
                return Err(invalid(&format!(
                    "{}.name",
                    member_path(&format!("{path}.values"), key)
                )));
            }
            cause.values.insert(key.clone(), value);
        }
    }
    cause.check().map_err(|_| invalid(path))?;
    // Keep the wire spelling, including optional empty objects. Only strings
    // that the app can draw from a value get display replacement.
    if let Some(values) = object.get_mut("values").and_then(Value::as_object_mut) {
        for (key, kind) in cause.values {
            let Some(value) = values.get_mut(&key) else {
                continue;
            };
            let clean = |value: &mut Value| {
                if let Some(text) = value.as_str() {
                    *value = replace_sentence_hidden(text).into();
                }
            };
            match kind {
                CauseValue::String(_) => clean(value),
                CauseValue::Thing { .. } => value.get_mut("name").into_iter().for_each(clean),
                CauseValue::Names { .. } => value["names"]
                    .as_array_mut()
                    .into_iter()
                    .flatten()
                    .for_each(clean),
                CauseValue::Quote { .. } => {
                    for field in ["text", "from"] {
                        value.get_mut(field).into_iter().for_each(clean);
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}
