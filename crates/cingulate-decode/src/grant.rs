use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_grant::{render, GrantPayload, Names, RecordFacts};
use cortexkit_fleet_records::{Computers, Grant, Record};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::Refusal;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GrantCardBody {
    pub record_b64url: String,
    pub payload_b64url: String,
}

impl GrantCardBody {
    fn record(&self) -> Result<Grant, Refusal> {
        let bytes = URL_SAFE_NO_PAD
            .decode(&self.record_b64url)
            .map_err(|_| invalid("grant.record_b64url", "expected unpadded base64url"))?;
        let record =
            Record::decode(&bytes).map_err(|error| invalid("grant.record_b64url", error.code()))?;
        match record {
            Record::Grant(record) => Ok(record),
            _ => Err(invalid(
                "grant.record_b64url",
                cortexkit_fleet_records::Refusal::KindUnexpected.code(),
            )),
        }
    }

    pub fn payload(&self) -> Result<GrantPayload, Refusal> {
        let record = self.record()?;
        let Computers::Listed(computers) = &record.computers else {
            return Err(invalid(
                "grant.record_b64url.computers",
                "expected machine ids",
            ));
        };
        let issued_at_ms = i64::try_from(record.issued_at_ms)
            .map_err(|_| invalid("grant.record_b64url.issued_at_ms", "out of range"))?;
        let bytes = URL_SAFE_NO_PAD
            .decode(&self.payload_b64url)
            .map_err(|_| invalid("grant.payload_b64url", "expected unpadded base64url"))?;
        GrantPayload::decode(
            &bytes,
            RecordFacts {
                id: &record.id,
                computers,
                payload_digest: &record.payload_digest,
                issued_at_ms,
            },
        )
        .map_err(|error| invalid("grant.payload_b64url", error))
    }

    pub fn deadline(&self, now_ms: i64, ttl_ms: Option<i64>) -> Result<i64, Refusal> {
        let delivery = i64::try_from(self.record()?.deliver_until_ms)
            .map_err(|_| invalid("grant.record_b64url.deliver_until_ms", "out of range"))?;
        if delivery <= now_ms {
            return Err(invalid(
                "grant.record_b64url.deliver_until_ms",
                "has passed",
            ));
        }
        let expiry = ttl_ms.map_or(delivery, |ttl| now_ms.saturating_add(ttl));
        if expiry > delivery {
            return Err(invalid(
                "expires_in_ms",
                "card expiry exceeds deliver_until_ms",
            ));
        }
        Ok(expiry)
    }
}

fn invalid(field: &str, detail: impl std::fmt::Display) -> Refusal {
    Refusal::invalid(format!("{field}: {detail}"))
}

fn closed<'a>(
    body: &'a Value,
    field: &str,
    fields: &[&str],
) -> Result<&'a serde_json::Map<String, Value>, Refusal> {
    let object = body
        .as_object()
        .ok_or_else(|| invalid(field, "expected an object"))?;
    if object.keys().any(|key| !fields.contains(&key.as_str())) {
        return Err(invalid(field, "unknown member"));
    }
    Ok(object)
}

pub(super) fn normalize(body: Value) -> Result<Value, Refusal> {
    let optional = ["requester_ref", "dedup_key", "expires_in_ms"];
    let filing = closed(
        &body,
        "grant filing",
        &[
            "kind",
            "grant",
            "requester_ref",
            "dedup_key",
            "expires_in_ms",
        ],
    )?;
    let grant = filing
        .get("grant")
        .ok_or_else(|| invalid("grant", "required"))?;
    let grant = closed(grant, "grant", &["record_b64url", "payload_b64url"])?;
    let encoded = |key| {
        grant
            .get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| invalid(&format!("grant.{key}"), "expected a string"))
    };
    let grant = GrantCardBody {
        record_b64url: encoded("record_b64url")?,
        payload_b64url: encoded("payload_b64url")?,
    };
    let card = render(&grant.payload()?, &Names::default());
    let mut request = json!({
        "kind": "grant", "grant": grant,
        "title": card.title,
        "prompt": format!("Review {} access row(s) on {} computer(s).", card.rows.len(), card.computers.len()),
        "facts": [{"label":"Issuer", "value":card.expert.issuer}],
        "options": [
            {"id":"approve", "label":"Approve", "effect":"grant"},
            {"id":"decline", "label":"Decline", "effect":"decline"}
        ],
        "default": "decline", "on_expiry": "deny", "urgency": "normal", "material_damage": false,
        "late_execution": "notify_only", "scope": {}, "target": {"kind":"grant", "label":"Grant"}
    });
    for field in optional {
        if let Some(value) = filing.get(field) {
            request[field] = value.clone();
        }
    }
    Ok(request)
}
