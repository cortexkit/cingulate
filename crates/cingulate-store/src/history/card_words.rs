use cingulate_decode::{lowercase_hex, words, ConsentOption};
use serde_json::{json, Value};

use crate::ElicitationRecord;

/// Build the subset of the card whose text the entry still has. The entry
/// keeps neither the options that weren't taken nor the rows that weren't picked.
pub(super) fn retained(
    record: &ElicitationRecord,
    option: Option<&ConsentOption>,
) -> Option<Value> {
    let request = &record.request;
    let words = request.words.as_ref()?;
    let mut card = json!({
        "title": request.title,
        "prompt": request.prompt,
        "target": request.target,
        "capabilities": request.capabilities,
    });
    if let Some(option) = option {
        card["options"] = json!([{"id": option.id, "label": record.taken_label(option)}]);
    }
    let (facts, fact_words): (Vec<_>, Vec<_>) = rows(record)
        .map(|(label, value, filed)| {
            let words = match filed {
                Filed::Warning(index) => json!({
                    "label": {"module": "cingulate", "code": "warning"},
                    "value": words["warnings"][index],
                }),
                Filed::Fact(index) => words["facts"][index].clone(),
            };
            (json!({"label": label, "value": value}), words)
        })
        .unzip();
    if facts.is_empty() {
        return project(record, card, words);
    }
    card["facts"] = json!(facts);
    let mut words = words.clone();
    words["facts"] = json!(fact_words);
    project(record, card, &words)
}

/// Where a row of an entry stood on the card.
pub(super) enum Filed {
    Warning(usize),
    Fact(usize),
}

/// The rows that an entry keeps as its `facts`, as label and value: first the card's
/// warnings, because they were the reason to think twice, then its facts. The digest of
/// an automation's code is left out, it tells a person nothing.
pub(super) fn rows(record: &ElicitationRecord) -> impl Iterator<Item = (&str, &str, Filed)> {
    let request = &record.request;
    let warnings = (request.warnings.iter().flatten().enumerate())
        .map(|(index, text)| ("Warning", text.as_str(), Filed::Warning(index)));
    let facts = (request.facts.iter().enumerate())
        .filter(|(_, fact)| !lowercase_hex(&fact.value, 64))
        .map(|(index, fact)| (fact.label.as_str(), fact.value.as_str(), Filed::Fact(index)));
    warnings.chain(facts)
}

fn project(record: &ElicitationRecord, mut card: Value, words: &Value) -> Option<Value> {
    let mut picked_words = Vec::new();
    if let (Some(picks), Some(selections)) = (&record.request.card_picks, &record.selections) {
        let sections: Vec<_> = picks["sections"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|section| {
                let key = section["key"].as_str()?;
                let selected = selections[key].as_array()?;
                let rows: Vec<_> = section["options"]
                    .as_array()?
                    .iter()
                    .filter(|row| selected.contains(&row["id"]))
                    .map(|row| {
                        let label = row["id"]
                            .as_str()
                            .and_then(|id| words["picks"][key]["rows"][id].get("label"));
                        picked_words.push(label.cloned().unwrap_or(Value::Null));
                        json!({"id": row["id"], "label": row["label"]})
                    })
                    .collect();
                (!rows.is_empty()).then(|| json!({"key": key, "options": rows}))
            })
            .collect();
        if !sections.is_empty() {
            card["card_picks"] = json!({"sections": sections});
        }
    }
    words::project(&mut card, words, |_| record.took_local_label());
    let mut words = card.get_mut("words").map(Value::take)?;
    if !picked_words.is_empty() {
        words["history_picked"] = json!(picked_words);
    }
    Some(words)
}
