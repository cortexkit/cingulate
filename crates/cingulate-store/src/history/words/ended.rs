use serde_json::{json, Value};

use super::{agent, answer, checked, lifted_name, named, named_thing, permission};
use super::{Entry, HistoryNames, Spelling, Spoken, EMPTY};

pub(super) fn of(
    kind: &str,
    before: &Entry,
    shown: &mut Entry,
    said: &Value,
    names: &HistoryNames,
) -> Option<Value> {
    let rows = before.get("details")?.as_array()?;
    let parts = said["details"].as_array()?;
    if rows.len() != parts.len() {
        return None;
    }
    let mut translated = shown.clone();
    let spoken = &said["summary"];
    let code = spoken["c"].as_str()?;
    let title = match (kind, code) {
        ("permission_removed", "history_revoked") => Some("Revoked"),
        ("permission_removed", "history_denial_removed") => Some("Removed a \"Don't allow\""),
        ("permission_given", "history_allowed") => Some("Allowed"),
        ("denial_given", "history_denial_given") => Some("Set a \"Don't allow\""),
        _ => None,
    };
    let facts = &spoken["v"];
    let summary = if let Some(title) = title {
        (facts["filed"] == true).then_some(())?;
        report_summary(code, title, facts, rows, parts)?
    } else if (kind, code) == ("denial_lifted", "history_denials_lifted")
        && facts["complete"] == true
    {
        lift_summary(facts, names)?
    } else {
        return None;
    };
    let summary = summary.apply_title(
        before.get("summary")?,
        translated.get_mut("summary")?,
        |words| super::checked_text(words, kind != "denial_lifted"),
    )?;
    let details = rows
        .iter()
        .zip(parts)
        .zip(translated.get_mut("details")?.as_array_mut()?)
        .map(|((row, part), shown)| {
            let label = permission::label(&part["l"], row["label"].as_str()?, names)?
                .apply(&row["label"], &mut shown["label"])?;
            let value = if kind == "denial_lifted" {
                lift_line(row, part, shown, names)?
            } else if let Some(filed) = part.get("filed") {
                filed_text(filed, row["value"].as_str()?)?
            } else {
                super::spoken_value(&part["p"], row["value"].as_str()?, names)?
                    .apply(&row["value"], &mut shown["value"])?
            };
            Some(json!({"label":label,"value":value}))
        })
        .collect::<Option<Vec<_>>>()?;
    let mut words = json!({"summary":summary,"details":details,
        "choice":{"answer":answer(kind, before.get("choice")?, &EMPTY)?}});
    if let Some(label) = before.get("subject").and_then(|who| who.get("label")) {
        super::visible(label.as_str()?).then_some(())?;
        if let Some(phrase) = said.get("subject_label") {
            let label_words = permission::value(phrase, label.as_str()?, names)?
                .apply(label, translated.get_mut("subject")?.get_mut("label")?)?;
            words["subject"] = json!({"label":label_words});
        }
    }
    *shown = translated;
    Some(words)
}

pub(in crate::history) fn filed_text(words: &Value, english: &str) -> Option<Value> {
    super::visible(english).then_some(())?;
    // Permission rows can use a Fonso id without supplying its name.
    super::checked_text(words, true)
}

fn report_summary(
    code: &str,
    title: &str,
    v: &Value,
    rows: &[Value],
    parts: &[Value],
) -> Option<Spoken> {
    let line = |index: u64| {
        let index = usize::try_from(index).ok()?;
        let english = rows.get(index)?["value"].as_str()?;
        let filed = filed_text(parts.get(index)?.get("filed")?, english)?;
        let words = if filed == "as_written" {
            json!({"written":english})
        } else {
            filed
        };
        Some(Spoken::new(words, english))
    };
    let about = match v["about"].as_u64() {
        Some(index) => Some(line(index)?),
        None => None,
    };
    let what = if let Some(index) = v["detail"].as_u64() {
        line(index)?
    } else {
        let part = parts.iter().find(|part| part["l"]["c"] == "kept_by")?;
        let module = &part["p"][0]["v"]["module"];
        Spoken::phrase(
            "a_permission_in",
            json!({"module":named_thing(module)?}),
            format!("a permission in {}", named(module)?),
        )
    };
    let mut parts = vec![Spoken::fixed(code, title)];
    parts.extend(about);
    parts.push(what);
    let more = v["more"].as_u64()?;
    if more != 0 {
        parts.push(Spoken::phrase(
            "and_more",
            json!({"count":more}),
            format!("and {more} more"),
        ));
    }
    Spoken::dots(parts)
}

pub(in crate::history) fn lift_english(values: &Value) -> String {
    lift_summary(values, &HistoryNames::default())
        .expect("lift facts")
        .text
        .original
}

pub(super) fn lift_summary(v: &Value, names: &HistoryNames) -> Option<Spoken> {
    let count = v["count"].as_u64()?;
    let title = if count == 1 {
        "Took back a \"Don't allow\" on all computers".to_owned()
    } else {
        format!("Took back {count} \"Don't allow\" rules on all computers")
    };
    let mut parts = vec![Spoken::phrase(
        "history_denials_lifted",
        json!({"count":count}),
        title,
    )];
    if let Some(holder) = v.get("holder") {
        let who = match holder["c"].as_str()? {
            "holder_fonso" => {
                let id = holder["v"]["fonso"]["id"].as_str()?;
                let name = names.agents.get(id).map_or(id, String::as_str);
                Spoken {
                    words: json!({"written":name}),
                    text: Spelling::slot(agent(id), name),
                }
            }
            "holder_project" => {
                let name = holder["v"]["project"].as_str()?;
                Spoken::new(json!({"written":name}), name)
            }
            "every_fonso" => Spoken::fixed("every_fonso", "Every Fonso"),
            _ => return None,
        };
        parts.push(who);
    }
    if let Some(what) = v.get("subject").and_then(named) {
        parts.push(Spoken::new(json!({"written":what}), what));
    }
    Spoken::dots(parts)
}

fn lift_line(row: &Value, part: &Value, shown: &mut Value, names: &HistoryNames) -> Option<Value> {
    let mut filed = part.get("filed")?.clone();
    let line = row["value"].as_str()?;
    let denial = &part["p"][0];
    let holder = &denial["v"]["holder"];
    let text = if holder["c"] == "holder_fonso" {
        let id = holder["v"]["fonso"]["id"].as_str()?;
        filed["values"]["fonso"]["name"] = json!(names.agents.get(id).map_or(id, String::as_str));
        lifted_name(line, "", denial, names)?
    } else {
        Spelling::plain(line)
    };
    let spoken = Spoken {
        words: checked(&filed)?,
        text,
    };
    spoken.apply(&row["value"], &mut shown["value"])
}
