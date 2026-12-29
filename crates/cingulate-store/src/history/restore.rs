use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};

use super::{agent, line, read::composed, words, HistoryNames};
use crate::Result;

pub(crate) struct OldComputer<'a> {
    pub id: String,
    pub device: String,
    pub name: &'a str,
}

#[derive(Default)]
pub(crate) struct Imported {
    pub count: u64,
    pub named_computer: bool,
    pub private_changes: bool,
}

pub(crate) fn visit(
    backup: &Connection,
    step: u32,
    live: Option<&Connection>,
    put: bool,
    computer: Option<&OldComputer<'_>>,
) -> Result<Imported> {
    if step < 38 {
        return Ok(Imported::default());
    }
    let mut query = backup.prepare(
        "SELECT seq,elicitation_id,answered_at_ms,agent_id,by_person,entry_json \
         FROM answer_history ORDER BY seq",
    )?;
    let mut about = (step >= 43)
        .then(|| backup.prepare("SELECT agent_id,place FROM answer_history_agents WHERE seq=?1"))
        .transpose()?;
    let mut rows = query.query([])?;
    let mut imported = Imported::default();
    while let Some(row) = rows.next()? {
        let Ok(raw) = row.get_ref(5)?.as_str() else {
            continue;
        };
        let Ok(mut entry) = serde_json::from_str::<Map<String, Value>>(raw) else {
            continue;
        };
        let private = super::private(&entry);
        let id: String = row.get(1)?;
        let at: i64 = row.get(2)?;
        let agent: Option<String> = row.get(3)?;
        let person: bool = row.get(4)?;
        let mut agents = Vec::new();
        if let Some(about) = &mut about {
            let mut rows = about.query([row.get::<_, i64>(0)?])?;
            while let Some(row) = rows.next()? {
                agents.push((row.get::<_, String>(0)?, row.get::<_, Option<i64>>(1)?));
            }
        } else if let Some(agent) = &agent {
            agents.push((agent.clone(), None));
        }
        if let Some(live) = live {
            let mut exists =
                live.prepare_cached("SELECT 1 FROM answer_history WHERE elicitation_id=?1")?;
            if exists.exists([&id])? {
                continue;
            }
            if put {
                let raw = if let Some(computer) = computer {
                    let given = id.starts_with(super::removal::GIVEN_ID_PREFIX);
                    let named = translate(&mut entry, computer, given);
                    if private {
                        if let Some(only_for) =
                            entry.get_mut("only_for").and_then(Value::as_object_mut)
                        {
                            only_for.insert("local_desktop".into(), json!(false));
                        }
                    }
                    imported.named_computer |= named;
                    // A long name can take the entry over the limit for new ones. That
                    // harms no page, while shortening it here would lose what it says.
                    serde_json::to_string(&entry)?
                } else {
                    raw.to_owned()
                };
                let seq = live.query_row(
                    "INSERT INTO answer_history(elicitation_id,answered_at_ms,agent_id,by_person,entry_json) \
                     VALUES(?1,?2,?3,?4,?5) RETURNING seq",
                    params![id, at, agent, person, raw],
                    |row| row.get::<_, i64>(0),
                )?;
                let mut insert = live.prepare_cached(
                    "INSERT INTO answer_history_agents(agent_id,answered_at_ms,seq,by_person,place) \
                     VALUES(?1,?2,?3,?4,?5)",
                )?;
                for (agent, place) in agents {
                    insert.execute(params![agent, at, seq, person, place])?;
                }
            }
        }
        if private {
            imported.private_changes = true;
        } else {
            imported.count += 1;
        }
    }
    Ok(imported)
}

pub(crate) fn insert_name(
    live: &Connection,
    fingerprint: &str,
    name: &str,
    class: Option<&str>,
    at: i64,
) -> Result<()> {
    live.execute(
        "INSERT INTO device_names(fingerprint,name,class,seen_at_ms) VALUES(?1,?2,?3,?4) \
         ON CONFLICT(fingerprint) DO UPDATE SET name=excluded.name,class=excluded.class, \
         seen_at_ms=excluded.seen_at_ms WHERE excluded.seen_at_ms>device_names.seen_at_ms",
        params![fingerprint, name, class, at],
    )?;
    Ok(())
}

pub(crate) fn newest_name(live: &Connection, fingerprint: &str) -> Result<Option<i64>> {
    Ok(live
        .prepare_cached("SELECT seen_at_ms FROM device_names WHERE fingerprint=?1")?
        .query_row([fingerprint], |row| row.get(0))
        .optional()?)
}

fn translate(entry: &mut Map<String, Value>, computer: &OldComputer<'_>, given: bool) -> bool {
    let mut named = false;
    if let Some(Value::Object(actor)) = entry.get_mut("answered_by") {
        let surface = actor.get("surface").and_then(Value::as_str);
        let here = surface == Some("operator_app")
            || (surface.is_none()
                && actor.get("place").and_then(Value::as_str) == Some("this_computer"));
        if here && actor.get("device").is_none_or(Value::is_null) {
            actor.remove("surface");
            actor.remove("place");
            actor.insert("device".into(), json!(computer.device));
            named = true;
        }
    }
    if let Some(said) = entry.get("said").cloned().filter(Value::is_object) {
        let (mut agents, mut computers) = Default::default();
        words::collect_named(&said, &mut agents, &mut computers);
        let names = HistoryNames {
            agents: agents
                .into_iter()
                .map(|id| {
                    let name = agent(&id);
                    (id, name)
                })
                .collect(),
            computers: computers
                .into_iter()
                .map(|id| {
                    let name = if id == computer.id {
                        computer.name.to_owned()
                    } else {
                        super::computer(&id)
                    };
                    (id, name)
                })
                .collect(),
            ..HistoryNames::default()
        };
        words::resolve(entry, &said, &names);
    } else if !given {
        let token = format!("{{computer:{}}}", computer.id);
        composed(entry, |text| {
            if text.contains(&token) {
                *text = text.replace(&token, computer.name);
            }
        });
    }
    let removed = entry.get("kind").and_then(Value::as_str) == Some("permission_removed");
    if given || removed {
        if let Some(Value::Array(details)) = entry.get_mut("details") {
            for detail in details {
                let scope = if given {
                    detail["label"] == "Counts on"
                } else {
                    detail["label"] == "Revoked on" || detail["label"] == "Removed on"
                };
                if scope && detail["value"] == "This computer" {
                    detail["value"] = json!(computer.name);
                }
            }
        }
    }
    if let Some(said) = entry.get_mut("said").and_then(Value::as_object_mut) {
        // A filed name is part of what the person read, not a placeholder for
        // the computer that the history is brought back from.
        for (key, value) in said.iter_mut() {
            if key != "card" {
                name_computers(value, computer);
            }
        }
        if let Some(Value::Array(details)) = said.get_mut("details") {
            for detail in details {
                if matches!(
                    detail["l"]["c"].as_str(),
                    Some("revoked_on" | "removed_on" | "counts_on")
                ) {
                    for phrase in detail
                        .get_mut("p")
                        .and_then(Value::as_array_mut)
                        .into_iter()
                        .flatten()
                    {
                        if phrase["c"] == "this_computer" {
                            *phrase = json!({"c": "computer", "v": {"computer": {"id": computer.id, "name": line(computer.name)}}});
                        }
                    }
                }
            }
        }
    }
    named
}

fn name_computers(value: &mut Value, computer: &OldComputer<'_>) {
    let name = |thing: &mut Value| {
        if thing["id"] == computer.id && thing.get("name").is_none() {
            thing["name"] = json!(line(computer.name));
        }
    };
    // Only the named computer fields can refer to this computer. A module or
    // subject may have the same id spelling without being a computer.
    match value {
        Value::Array(values) => values
            .iter_mut()
            .for_each(|value| name_computers(value, computer)),
        Value::Object(values) => {
            for (key, value) in values {
                match (key.as_str(), value) {
                    ("computer", value) => name(value),
                    ("computers", Value::Array(things)) => things.iter_mut().for_each(name),
                    (_, value) => name_computers(value, computer),
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restoring_names_changes_composed_phrases_but_not_filed_names() {
        let computer = OldComputer {
            id: "sample-id".into(),
            device: "sample-device".into(),
            name: "Restored name",
        };
        let mut entry = json!({"said":{
            "summary":{"c":"computer","v":{"computer":{"id":"sample-id"}}},
            "card":{"title":{"code":"name","values":{"computer":{"id":"sample-id","name":"Filed name"}}}}
        }}).as_object().unwrap().clone();
        let card = entry["said"]["card"].clone();
        translate(&mut entry, &computer, false);
        assert_eq!(entry["said"]["card"], card);
        assert_eq!(
            entry["said"]["summary"]["v"]["computer"]["name"],
            "Restored name"
        );
    }

    #[test]
    fn a_restore_renames_only_the_typed_slots_in_a_modern_row() {
        let computer = OldComputer {
            id: "10000000000000000000000000000000".into(),
            device: "sample-device".into(),
            name: "Study",
        };
        let token = super::super::computer(&computer.id);
        let mut entry = json!({
            "kind":"grant", "details":[{"label":"garden","value":format!("Notes in {token} · Version 2 on {token}")}],
            "said":{"details":[{"p":[
                {"c":"subject","v":{"kind":"ability","subject":{"id":"notes","name":"Notes"},"place":"in","resource":{"id":"orchard","name":token}}},
                {"c":"automation_version","v":{"version":2,"computer":{"id":computer.id}}}
            ]}]}
        }).as_object().unwrap().clone();
        translate(&mut entry, &computer, false);
        assert_eq!(
            entry["details"][0]["value"],
            format!("Notes in {token} · Version 2 on Study")
        );
        assert_eq!(
            entry["said"]["details"][0]["p"][1]["v"]["computer"]["name"],
            "Study"
        );
    }
}
