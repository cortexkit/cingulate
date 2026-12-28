//! Check display metadata against the rows the reader will actually receive.
use cingulate_decode::hidden_characters::is_strict_name_hidden;
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    sync::Mutex,
};

pub(super) const CAPABILITY: &str = "permissions-linked-rows/v1";
const LINK: &str = "ends_with_row";

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Cause {
    LinkNotString,
    NamedRowMissing,
    NamedIdRepeated,
    InvalidHolder,
    DifferentHolder,
    NotAGrant,
    SelfLink,
    Chain,
    Service,
    Plugin,
    ServiceAndPlugin,
    EndedNotArray,
    EndedCount,
    EndedIdNotString,
    EndedPressedId,
    EndedIdRepeated,
}

#[derive(Default)]
pub(super) struct Warnings(Mutex<HashSet<(String, Cause)>>);

impl Warnings {
    fn warn(&self, module: &str, cause: Cause) {
        let first = self
            .0
            .lock()
            .expect("permission metadata warnings lock")
            .insert((module.to_owned(), cause));
        if first {
            tracing::warn!(
                module,
                ?cause,
                "ignored invalid permissions display metadata"
            );
        }
    }

    pub(super) fn project(&self, module: &str, rows: &mut [Value]) {
        if rows.iter().any(|row| row.get(LINK).is_some()) {
            let mut ids = HashMap::new();
            for row in rows.iter() {
                if let Some(id) = row["id"].as_str() {
                    ids.entry(id)
                        .and_modify(|first| *first = None)
                        .or_insert(Some(row));
                }
            }
            // Read all links before dropping any. An invalid link on a named row
            // still makes a link to it a chain, regardless of the listing order.
            let invalid: Vec<_> = rows
                .iter()
                .enumerate()
                .filter_map(|(i, row)| Some((i, check_link(row, row.get(LINK)?, &ids).err()?)))
                .collect();
            for (i, cause) in invalid {
                rows[i].as_object_mut().expect("row with link").remove(LINK);
                self.warn(module, cause);
            }
        }
        for fields in rows.iter_mut().filter_map(Value::as_object_mut) {
            match (fields.get("service"), fields.get("plugin")) {
                (Some(_), Some(_)) => {
                    fields.remove("service");
                    fields.remove("plugin");
                    self.warn(module, Cause::ServiceAndPlugin);
                }
                (Some(service), None) if !valid_service(service) => {
                    fields.remove("service");
                    self.warn(module, Cause::Service);
                }
                (None, Some(plugin)) if !valid_plugin(plugin) => {
                    fields.remove("plugin");
                    self.warn(module, Cause::Plugin);
                }
                _ => {}
            }
        }
    }

    pub(super) fn ended<'a>(
        &self,
        module: &str,
        pressed: &str,
        claimed: Option<&Value>,
        live_rows: Option<&'a [Value]>,
    ) -> Vec<&'a Value> {
        let Some(claimed) = claimed else {
            return Vec::new();
        };
        match ended_ids(pressed, claimed) {
            Ok(ids) => live_rows.map_or_else(Vec::new, |rows| {
                // Use the rows from the pre-read for both the answer and history.
                let mut known = HashMap::new();
                for row in rows {
                    if let Some(id) = row["id"].as_str() {
                        known.entry(id).or_insert(row);
                    }
                }
                ids.into_iter()
                    .filter_map(|id| known.get(id).copied())
                    .collect()
            }),
            Err(cause) => {
                self.warn(module, cause);
                Vec::new()
            }
        }
    }
}

fn check_link(row: &Value, link: &Value, ids: &HashMap<&str, Option<&Value>>) -> Result<(), Cause> {
    let id = link.as_str().ok_or(Cause::LinkNotString)?;
    let named = ids
        .get(id)
        .ok_or(Cause::NamedRowMissing)?
        .ok_or(Cause::NamedIdRepeated)?;
    if row["id"] == id {
        return Err(Cause::SelfLink);
    }
    if row.get("effect").is_some() || named.get("effect").is_some() {
        return Err(Cause::NotAGrant);
    }
    if named.get(LINK).is_some() {
        return Err(Cause::Chain);
    }
    let holder = &row["holder"];
    if holder["kind"].as_str().is_none_or(str::is_empty) {
        return Err(Cause::InvalidHolder);
    }
    if holder != &named["holder"] {
        return Err(Cause::DifferentHolder);
    }
    Ok(())
}

fn valid_service(value: &Value) -> bool {
    value.as_str().is_some_and(|id| {
        (1..=64).contains(&id.len())
            && id
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    })
}

fn valid_plugin(value: &Value) -> bool {
    value.as_object().is_some_and(|plugin| {
        plugin.get("id").and_then(Value::as_str).is_some_and(|id| {
            (1..=214).contains(&id.len()) && id.bytes().all(|b| (b'!'..=b'~').contains(&b))
        }) && plugin.get("name").is_none_or(|name| {
            name.as_str().is_some_and(|name| {
                (1..=64).contains(&name.chars().count()) && !name.chars().any(is_strict_name_hidden)
            })
        })
    })
}

fn ended_ids<'a>(pressed: &str, claimed: &'a Value) -> Result<Vec<&'a str>, Cause> {
    let claimed = claimed.as_array().ok_or(Cause::EndedNotArray)?;
    if !(1..=100).contains(&claimed.len()) {
        return Err(Cause::EndedCount);
    }
    let mut seen = HashSet::with_capacity(claimed.len());
    claimed
        .iter()
        .map(|value| {
            let id = value.as_str().ok_or(Cause::EndedIdNotString)?;
            if id == pressed {
                return Err(Cause::EndedPressedId);
            }
            if !seen.insert(id) {
                return Err(Cause::EndedIdRepeated);
            }
            Ok(id)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{io::Write, sync::Arc};

    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);

    impl Write for Log {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().write(bytes)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn malformed_ended_lists_warn_once_per_module_and_cause_without_values() {
        let output = Log::default();
        let writer = output.clone();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            let warnings = Warnings::default();
            for (module, claimed) in [
                ("vault", json!(["private-pressed"])),
                ("vault", json!(["private-pressed"])),
                ("vault", json!(["private-row", 9])),
                ("connections", json!(["private-pressed"])),
            ] {
                assert!(warnings
                    .ended(module, "private-pressed", Some(&claimed), None)
                    .is_empty());
            }
        });
        let bytes = output.0.lock().unwrap();
        let output = std::str::from_utf8(&bytes).unwrap();
        assert_eq!(output.lines().count(), 3, "{output}");
        assert!(output.contains("cause=EndedPressedId"));
        assert!(output.contains("cause=EndedIdNotString"));
        assert!(!output.contains("private"), "{output}");
    }
}
