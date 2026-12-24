use std::collections::BTreeMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_grant::{render, CardRow, GrantPayload, Names, RecordFacts, SubjectKind};
use cortexkit_fleet_records::{
    encode_container, encode_list_container, verify, Computers, Context, Grant, KeyBook, Kind,
    Record, Signer,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{Fact, Refusal};

mod choices;
mod container;
mod signatures;
pub use choices::{GrantAlternatives, GrantBatch, GrantDuration, GrantLocalAnswer, GrantRequest};
pub use container::{SignedDeny, SignedGrant, SignedLift, SignedRecord};
pub use signatures::{CardSignatures, SignedThings};

pub(crate) use choices::{joined_names, subject_names, SubjectNames};

/// The longest delivery window a fleet record may have.
const MAX_DELIVERY_WINDOW_MS: i64 = 7 * 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GrantCardBody {
    pub record_b64url: String,
    pub payload_b64url: String,
    /// Display names by subject id, on a card with one record. The filing
    /// guard supplies them; they are neither signed nor part of the grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_names: Option<BTreeMap<String, String>>,
}

pub struct GrantSignature {
    signer: Signer,
    bytes: Vec<u8>,
}

impl GrantSignature {
    pub fn parse(value: Option<&Value>) -> Result<Self, Refusal> {
        let fields = value.and_then(Value::as_object).ok_or_else(|| {
            invalid_answer("approve requires grantSignature: {signer, signature_b64url}")
        })?;
        if fields
            .keys()
            .any(|key| !matches!(key.as_str(), "signer" | "signature_b64url"))
        {
            return Err(invalid_answer("grantSignature contains an unknown member"));
        }
        Self::parse_fields(fields.get("signer"), fields.get("signature_b64url")).map_err(|detail| {
            Refusal::new(
                "elicitation_invalid_answer",
                format!("grantSignature.{detail}"),
            )
        })
    }

    /// Validate the device signer and signature encoding shared by grants and settings.
    pub fn parse_fields(
        signer: Option<&Value>,
        signature: Option<&Value>,
    ) -> Result<Self, &'static str> {
        let fingerprint = signer
            .and_then(Value::as_str)
            .filter(|s| sha256_hex(s))
            .ok_or("signer must be 64 lowercase hex characters")?;
        let bytes = signature
            .and_then(Value::as_str)
            .filter(|s| s.len() <= 342) // Unpadded base64url of a 256-byte RSA signature.
            .and_then(|s| URL_SAFE_NO_PAD.decode(s).ok())
            .ok_or("signature_b64url must be unpadded base64url of at most 256 bytes")?;
        if bytes.len() != 256 && !ecdsa_der_shape(&bytes) {
            return Err("signature_b64url must decode to 256 bytes or a P-256 DER sequence");
        }
        Ok(Self {
            signer: Signer::Device {
                fingerprint: fingerprint.to_owned(),
            },
            bytes,
        })
    }

    pub fn encode_container(
        &self,
        record: &Record,
        payload: &[u8],
    ) -> Result<Vec<u8>, cortexkit_fleet_records::Refusal> {
        encode_container(record, &self.signer, &self.bytes, Some(payload))
    }
}

fn sha256_hex(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn invalid_answer(message: &str) -> Refusal {
    Refusal::new("elicitation_invalid_answer", message)
}

// Only check the DER form of the two integers; the guard checks the signature.
fn ecdsa_der_shape(bytes: &[u8]) -> bool {
    fn integer(bytes: &[u8]) -> Option<&[u8]> {
        let [0x02, len @ 1..=33, body @ ..] = bytes else {
            return None;
        };
        let (value, rest) = body.split_at_checked(usize::from(*len))?;
        let [first, tail @ ..] = value else {
            return None;
        };
        if first & 0x80 != 0
            || (*len == 33 && *first != 0)
            || (*first == 0 && tail.first().is_some_and(|next| next & 0x80 == 0))
        {
            return None;
        }
        Some(rest)
    }

    match bytes {
        [0x30, len @ 6..=70, body @ ..] if usize::from(*len) == body.len() => integer(body)
            .and_then(integer)
            .is_some_and(|rest| rest.is_empty()),
        _ => false,
    }
}

impl GrantCardBody {
    pub(crate) fn record(&self, field: &str) -> Result<Grant, Refusal> {
        let field = format!("{field}.record_b64url");
        let bytes = URL_SAFE_NO_PAD
            .decode(&self.record_b64url)
            .map_err(|_| invalid(&field, "expected unpadded base64url"))?;
        let record = Record::decode(&bytes).map_err(|error| invalid(&field, error.code()))?;
        match record {
            Record::Grant(record) => Ok(record),
            _ => Err(invalid(
                &field,
                cortexkit_fleet_records::Refusal::KindUnexpected.code(),
            )),
        }
    }

    pub fn payload(&self) -> Result<GrantPayload, Refusal> {
        self.payload_at("grant", &self.record("grant")?)
    }

    pub(crate) fn payload_at(&self, field: &str, record: &Grant) -> Result<GrantPayload, Refusal> {
        let Computers::Listed(computers) = &record.computers else {
            return Err(invalid(
                &format!("{field}.record_b64url.computers"),
                "expected machine ids",
            ));
        };
        let issued_at_ms = i64::try_from(record.issued_at_ms).map_err(|_| {
            invalid(
                &format!("{field}.record_b64url.issued_at_ms"),
                "out of range",
            )
        })?;
        let field = format!("{field}.payload_b64url");
        let bytes = URL_SAFE_NO_PAD
            .decode(&self.payload_b64url)
            .map_err(|_| invalid(&field, "expected unpadded base64url"))?;
        GrantPayload::decode(
            &bytes,
            RecordFacts {
                id: &record.id,
                computers,
                payload_digest: &record.payload_digest,
                issued_at_ms,
            },
        )
        .map_err(|error| {
            if field == "grant.payload_b64url" || error.field == "$" {
                invalid(&field, error)
            } else {
                invalid(&format!("{field}.{}", error.field), error.code)
            }
        })
    }

    /// Whether the permission itself has ended. Its time runs from the record's
    /// issue, so it can end while the card can still be answered.
    pub fn ended(&self, now_ms: i64) -> Result<bool, Refusal> {
        Ok(self
            .payload()?
            .expires_at_ms()
            .is_some_and(|at| at <= now_ms))
    }

    /// The issuer on the unsigned record. Grant cards check only the payload's
    /// issuer; a grant carried on an automation install card checks both.
    pub fn record_issuer(&self) -> Result<String, Refusal> {
        Ok(self.record("grant")?.issuer)
    }

    pub fn requires_groups_feature(&self) -> Result<bool, Refusal> {
        Ok(self.payload()?.requires_groups_feature())
    }

    /// The record with its payload and signature, as a guard reads it. With
    /// `digests` the signature is over that whole list, which every container of
    /// the card then carries.
    pub fn signed_container(
        &self,
        signature: &GrantSignature,
        digests: Option<&[String]>,
    ) -> Result<(String, Vec<u8>), Refusal> {
        let record = self.record("grant")?;
        let id = record.id.clone();
        let payload = URL_SAFE_NO_PAD
            .decode(&self.payload_b64url)
            .map_err(|_| invalid("grant.payload_b64url", "expected unpadded base64url"))?;
        let record = Record::Grant(record);
        let container = match digests {
            None => signature.encode_container(&record, &payload),
            Some(digests) => encode_list_container(
                &record,
                &signature.signer,
                digests,
                &signature.bytes,
                Some(&payload),
            ),
        }
        .map_err(|error| invalid("grant container", error.code()))?;
        Ok((id, container))
    }

    /// Whether a container of this record was signed by a device in `keys` that
    /// may still sign. It doesn't matter here which computers the record names.
    pub fn signature_verifies(
        &self,
        container: &[u8],
        keys: &dyn KeyBook,
        now_ms: i64,
    ) -> Result<bool, Refusal> {
        Ok(self.verified(container, keys, now_ms)?.is_ok())
    }

    /// Whether a device in `keys` signed something else than this record. It isn't
    /// said of a device that `keys` doesn't know, because its key may still arrive.
    pub fn signature_is_wrong(
        &self,
        container: &[u8],
        keys: &dyn KeyBook,
        now_ms: i64,
    ) -> Result<bool, Refusal> {
        Ok(self.verified(container, keys, now_ms)? == Err("signature_invalid"))
    }

    /// `Err` is the code of the first check that the container didn't pass.
    fn verified(
        &self,
        container: &[u8],
        keys: &dyn KeyBook,
        now_ms: i64,
    ) -> Result<Result<(), &'static str>, Refusal> {
        let record = self.record("grant")?;
        let Computers::Listed(computers) = &record.computers else {
            return Ok(Err("record_invalid"));
        };
        let Some(machine_id) = computers.first() else {
            return Ok(Err("record_invalid"));
        };
        let context = Context {
            expected_kinds: &[Kind::Grant],
            fleet_id: &record.fleet_id,
            machine_id,
            now_ms: u64::try_from(now_ms).unwrap_or_default(),
            keys,
            first_apply: true,
        };
        Ok(verify(container, &context)
            .map(|_| ())
            .map_err(|error| error.code()))
    }

    pub fn deadline(&self, now_ms: i64, ttl_ms: Option<i64>) -> Result<i64, Refusal> {
        self.deadline_at("grant", now_ms, ttl_ms)
    }

    fn deadline_at(&self, field: &str, now_ms: i64, ttl_ms: Option<i64>) -> Result<i64, Refusal> {
        let members = format!("{field}.record_b64url");
        let delivery_field = format!("{members}.deliver_until_ms");
        let delivery = self.delivery(&self.record(field)?, &members, now_ms)?;
        let expiry = ttl_ms.map_or(delivery, |ttl| now_ms.saturating_add(ttl));
        if expiry > delivery {
            return Err(invalid(
                if field == "grant" {
                    "expires_in_ms"
                } else {
                    &delivery_field
                },
                if field == "grant" {
                    "card expiry exceeds deliver_until_ms"
                } else {
                    "expires_in_ms exceeds this delivery deadline"
                },
            ));
        }
        Ok(expiry)
    }

    /// The delivery deadline of a record that can still be delivered. `members` is
    /// the path of the filed object that holds the record's times.
    pub(crate) fn delivery(
        &self,
        record: &Grant,
        members: &str,
        now_ms: i64,
    ) -> Result<i64, Refusal> {
        let delivery_field = format!("{members}.deliver_until_ms");
        let delivery = i64::try_from(record.deliver_until_ms)
            .map_err(|_| invalid(&delivery_field, "out of range"))?;
        let issued = i64::try_from(record.issued_at_ms)
            .map_err(|_| invalid(&format!("{members}.issued_at_ms"), "out of range"))?;
        if delivery <= now_ms {
            return Err(invalid(&delivery_field, "has passed"));
        }
        // Apps and guards refuse a longer window, so nobody could approve the card.
        if delivery > issued.saturating_add(MAX_DELIVERY_WINDOW_MS) {
            return Err(invalid(
                &delivery_field,
                "is more than 7 days after issued_at_ms",
            ));
        }
        Ok(delivery)
    }
}

pub(crate) fn invalid(field: &str, detail: impl std::fmt::Display) -> Refusal {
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

pub(crate) fn decode_entry(value: &Value, path: &str) -> Result<GrantCardBody, Refusal> {
    let fields = value
        .as_object()
        .ok_or_else(|| invalid(path, "expected an object"))?;
    if let Some(key) = fields
        .keys()
        .find(|key| !matches!(key.as_str(), "record_b64url" | "payload_b64url"))
    {
        return Err(invalid(&format!("{path}.{key}"), "unknown member"));
    }
    let encoded = |key| {
        fields
            .get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| invalid(&format!("{path}.{key}"), "expected a string"))
    };
    Ok(GrantCardBody {
        record_b64url: encoded("record_b64url")?,
        payload_b64url: encoded("payload_b64url")?,
        subject_names: None,
    })
}

fn count(count: usize, noun: &str) -> String {
    format!("{count} {noun}{}", if count == 1 { "" } else { "s" })
}

fn row_facts(rows: &[CardRow]) -> Vec<Fact> {
    rows.iter()
        .flat_map(|row| {
            [
                ("Can read", &row.reads),
                ("Can change", &row.changes),
                ("Can send", &row.sends),
            ]
        })
        .filter(|(_, actions)| !actions.is_empty())
        .map(|(label, actions)| Fact {
            label: label.into(),
            value: actions.join(", "),
        })
        .collect()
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
    let (grant, payloads, options) = choices::decode(grant)?;
    // Every payload shares the decision, but a mixed batch must not use a bot-only title.
    let title_payload = payloads
        .iter()
        .find(|payload| {
            payload
                .rows()
                .iter()
                .any(|row| row.subject().kind != SubjectKind::Bot)
        })
        .unwrap_or(&payloads[0]);
    let title = render(title_payload, &Names::default()).title;
    let computers = payloads
        .iter()
        .flat_map(|payload| payload.computers())
        .collect::<std::collections::BTreeSet<_>>();
    let rows: Vec<_> = payloads
        .iter()
        .flat_map(|payload| render(payload, &Names::default()).rows)
        .collect();
    // Alternatives offer one permission for different times.
    let permissions = match grant {
        GrantRequest::Alternatives(_) => 1,
        _ => rows.len(),
    };
    let mut request = json!({
        "kind": "grant", "grant": grant,
        "title": title,
        // Names are known only when the card is served, where a line with them takes this one's place.
        "prompt": format!("{} on {}.", count(permissions, "permission"), count(computers.len(), "computer")),
        "facts": row_facts(&rows),
        "options": options,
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

#[cfg(test)]
mod tests {
    use super::*;
    use cingulate_grant::NamedId;

    #[test]
    fn grant_summary_groups_nonempty_action_labels_by_row_and_effect() {
        let row = |reads: &[&str], changes: &[&str], sends: &[&str]| {
            let unnamed = NamedId {
                id: "sample".into(),
                name: "sample".into(),
                name_source: "unknown".into(),
                workers: None,
                flow: None,
                destination: None,
                destination_line: None,
                destination_computer: None,
            };
            let labels = |labels: &[&str]| labels.iter().map(|label| (*label).into()).collect();
            CardRow {
                holder: unnamed.clone(),
                subject: unnamed,
                resource: None,
                reads: labels(reads),
                changes: labels(changes),
                sends: labels(sends),
                row_key: "sample".into(),
                groups: vec![],
                methods: None,
            }
        };
        let facts = row_facts(&[
            row(&["List notes", "Read a note"], &[], &["Share a note"]),
            row(&["Read folders"], &["Rename folders"], &[]),
        ]);
        assert_eq!(
            json!(facts),
            json!([
                {"label":"Can read", "value":"List notes, Read a note"},
                {"label":"Can send", "value":"Share a note"},
                {"label":"Can read", "value":"Read folders"},
                {"label":"Can change", "value":"Rename folders"}
            ])
        );
    }
}
