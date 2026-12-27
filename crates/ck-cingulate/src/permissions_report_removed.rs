//! A module reports what its own switch or button already removed.
use cingulate_decode::{lowercase_hex, Refusal};
use cingulate_store::{requester_name, HistoryPerson, RemovalReport, RemovedPermission};
use serde_json::{json, Value};

use crate::{own_cards::on_own_route, permissions_deny_check as deny_check, Handler, Reply, Stamp};

pub(super) const METHOD: &str = "permissions.report_removed";
pub(super) const CAPABILITY: &str = "history-removals/v1";

fn invalid(field: &str) -> Refusal {
    Refusal::new("invalid_params", json!({"field": field}).to_string()).reason("param_type")
}

fn only(value: &Value, members: &[&str], field: &str) -> Result<(), Refusal> {
    let object = value.as_object().ok_or_else(|| invalid(field))?;
    if let Some(extra) = object.keys().find(|key| !members.contains(&key.as_str())) {
        return Err(invalid(extra));
    }
    Ok(())
}

fn text<'a>(value: &'a Value, field: &str) -> Result<&'a str, Refusal> {
    value[field]
        .as_str()
        .filter(|text| !text.trim().is_empty())
        .ok_or_else(|| invalid(field))
}

fn person(value: Option<&Value>) -> Result<HistoryPerson<'_>, Refusal> {
    let Some(value) = value else {
        return Ok(HistoryPerson::default());
    };
    only(value, &["place", "device", "verified"], "by")?;
    // History doesn't expose the reported place, and newer reporters may know another one.
    if value.get("place").is_some_and(|place| !place.is_string()) {
        return Err(invalid("by.place"));
    }
    let device = value
        .get("device")
        .map(|device| {
            device
                .as_str()
                .filter(|id| lowercase_hex(id, 32))
                .ok_or_else(|| invalid("by.device"))
        })
        .transpose()?;
    let verified = match value.get("verified") {
        None => false,
        Some(Value::Bool(true)) => true,
        _ => return Err(invalid("by.verified")),
    };
    Ok(HistoryPerson {
        surface: None,
        device,
        verified,
    })
}

fn rows(params: &Value) -> Result<Vec<&Value>, Refusal> {
    let listed = params["rows"]
        .as_array()
        .filter(|rows| (1..=64).contains(&rows.len()))
        .ok_or_else(|| invalid("rows"))?;
    let mut distinct: Vec<&Value> = Vec::new();
    for row in listed {
        text(row, "id")?;
        text(row, "scope_label")?;
        if !row["holder"].is_object() {
            return Err(invalid("holder"));
        }
        if row.get("effect").is_some_and(|effect| effect != "deny") {
            return Err(invalid("effect"));
        }
        // Multiple stored grants can give the same person the same permission.
        if !distinct.iter().any(|first| {
            first["holder"] == row["holder"]
                && first["effect"] == row["effect"]
                && first["scope_label"] == row["scope_label"]
        }) {
            distinct.push(row);
        }
    }
    Ok(distinct)
}

impl Handler {
    pub(super) async fn report_removed(&self, stamp: &Stamp, params: &Value) -> Reply {
        if !on_own_route(stamp) || stamp.harness.starts_with("fed-") {
            return Err(stamp.refuse());
        }
        only(
            params,
            &[
                "id",
                "removed_at_ms",
                "scope",
                "pressed",
                "by",
                "rows",
                "more",
            ],
            "params",
        )?;
        let id = text(params, "id")?;
        if id.len() > 64
            || !id
                .bytes()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'_' | b'-'))
        {
            return Err(invalid("id"));
        }
        let when = params["removed_at_ms"]
            .as_i64()
            .filter(|when| *when >= 0)
            .ok_or_else(|| invalid("removed_at_ms"))?
            .min(self.inner.options.clock.now_ms());
        let all_computers = match text(params, "scope")? {
            "all_computers" => true,
            "this_computer" => false,
            _ => return Err(invalid("scope")),
        };
        let pressed = text(params, "pressed")?;
        if pressed.chars().count() > 32 {
            return Err(invalid("pressed"));
        }
        let by = person(params.get("by"))?;
        let rows = rows(params)?;
        let more = params.get("more").map_or(Ok(0), |value| {
            value
                .as_u64()
                .filter(|n| *n > 0 && *n <= u64::MAX - rows.len() as u64)
                .ok_or_else(|| invalid("more"))
        })?;
        let label = stamp.label();
        let module_id = label.strip_prefix("reserved:").expect("module's own route");
        let module = requester_name(label).unwrap_or(module_id);
        let first = rows[0];
        let check = deny_check::classify(deny_check::TargetRow::Listed(Some(first)), module);
        let line = deny_check::removed(Some(first), check.as_ref(), module);
        let removed = RemovedPermission {
            summary: &line,
            row: Some(first),
            module,
            module_id,
            all_computers,
        };
        let report = RemovalReport {
            id,
            pressed,
            rows: &rows,
            more,
        };
        self.with_store(|store| store.record_removal_report(removed, report, by, when))
            .await
            .map_err(|mut error| {
                // A report must be retried if the store could not be opened yet, too.
                if error.code == "consent_unavailable" {
                    error.code = crate::STORE_ERROR;
                }
                error
            })?;
        Ok(json!({"recorded": true}))
    }
}
