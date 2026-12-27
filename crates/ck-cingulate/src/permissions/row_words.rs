use serde_json::{json, Map, Value};

pub(in crate::permissions) const LIST_LIMIT: usize = 3 * 1024 * 1024;

pub(crate) fn written(fields: &mut Map<String, Value>, member: &str, code: &str) {
    replace(fields, member, json!({"module":"cingulate", "code":code}));
}

pub(super) fn replace(fields: &mut Map<String, Value>, member: &str, phrase: Value) {
    if let Some(words) = fields.get_mut("words").and_then(Value::as_object_mut) {
        words.insert(member.into(), phrase);
    }
}

pub(crate) fn forget_line(fields: &mut Map<String, Value>) {
    fields.remove("line");
    if let Some(words) = fields.get_mut("words").and_then(Value::as_object_mut) {
        words.remove("line");
    }
}

pub(super) fn omit_for_size(reply: &mut Value) {
    if serde_json::to_vec(reply).is_ok_and(|bytes| bytes.len() > LIST_LIMIT) {
        for module in reply["modules"].as_array_mut().into_iter().flatten() {
            for row in super::inventory_grants_mut(module).into_iter().flatten() {
                if let Some(fields) = row.as_object_mut() {
                    fields.remove("words");
                }
            }
        }
    }
}
