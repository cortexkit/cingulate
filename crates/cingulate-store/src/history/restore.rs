use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};

use super::read::composed;
use crate::Result;

pub(crate) struct OldComputer<'a> {
    pub token: String,
    pub device: String,
    pub name: &'a str,
}

#[derive(Default)]
pub(crate) struct Imported {
    pub count: u64,
    pub named_computer: bool,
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
                    imported.named_computer |= translate(&mut entry, computer);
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
        imported.count += 1;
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

fn translate(entry: &mut Map<String, Value>, computer: &OldComputer<'_>) -> bool {
    let mut named = false;
    if let Some(Value::Object(actor)) = entry.get_mut("answered_by") {
        if actor.get("surface").and_then(Value::as_str) == Some("operator_app")
            && actor.get("device").is_none_or(Value::is_null)
        {
            actor.remove("surface");
            actor.insert("device".into(), json!(computer.device));
            named = true;
        }
    }
    composed(entry, |text| {
        if text.contains(&computer.token) {
            *text = text.replace(&computer.token, computer.name);
        }
    });
    if entry.get("kind").and_then(Value::as_str) == Some("permission_removed") {
        if let Some(Value::Array(details)) = entry.get_mut("details") {
            for detail in details {
                if detail["label"] == "Removed on" && detail["value"] == "This computer" {
                    detail["value"] = json!(computer.name);
                }
            }
        }
    }
    named
}
