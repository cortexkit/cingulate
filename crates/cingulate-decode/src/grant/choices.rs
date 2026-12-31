use std::collections::{BTreeMap, BTreeSet};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_grant::{hour_grant, Decision, GrantPayload, Holder, Row, SubjectKind};
use cingulate_statements::{Body, Coverage, Retained, Scope, Statement, StatementError};
use cortexkit_fleet_records::{Grant, Record, MAX_DIGESTS};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{
    decode_entry, invalid, invalid_answer, CardSignatures, GrantCardBody, GrantSignature,
    SignedThings,
};
use crate::{secret_use, Refusal, SecretUse, SecretUseItem};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum GrantRequest {
    Single(GrantCardBody),
    Alternatives(GrantAlternatives),
    Batch(GrantBatch),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GrantAlternatives {
    pub alternatives: Vec<GrantCardBody>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_choices: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_statement_b64url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hour: Option<GrantHour>,
}

/// An hour that starts with the person's yes. Its record doesn't exist before: the
/// device, Approvals and the guard each build it from one of the alternatives.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GrantHour {
    /// The id that the record will have.
    pub grant_id: String,
    /// The grant id of the alternative that it is built from.
    pub from: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GrantBatch {
    pub records: Vec<GrantCardBody>,
    /// As on a card with one record, for the subjects of every record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_names: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum GrantDuration {
    Hour,
    Lasting,
}

pub(crate) type SubjectNames = BTreeMap<String, String>;

/// The guard looks the names up for every filing: a newer name counts, and one
/// that is missing now stays as it was.
pub(crate) fn joined_names(
    earlier: Option<&SubjectNames>,
    newer: Option<&SubjectNames>,
) -> Option<SubjectNames> {
    let mut names = earlier.cloned();
    for (id, name) in newer.into_iter().flatten() {
        names
            .get_or_insert_default()
            .insert(id.clone(), name.clone());
    }
    names
}

impl GrantRequest {
    pub fn alternatives(&self) -> bool {
        matches!(self, Self::Alternatives(_))
    }

    pub fn batch(&self) -> bool {
        matches!(self, Self::Batch(_))
    }

    pub fn entries(&self) -> &[GrantCardBody] {
        match self {
            Self::Single(entry) => std::slice::from_ref(entry),
            Self::Alternatives(grant) => &grant.alternatives,
            Self::Batch(grant) => &grant.records,
        }
    }

    /// The guard's display names by subject id, as filed. A name may still be
    /// unfit to show.
    pub fn subject_names(&self) -> Option<&BTreeMap<String, String>> {
        match self {
            Self::Single(grant) => grant.subject_names.as_ref(),
            Self::Alternatives(_) => None,
            Self::Batch(grant) => grant.subject_names.as_ref(),
        }
    }

    /// The names of this filing and of one that repeats it.
    pub(crate) fn joined_subject_names(&self, newer: &Self) -> Option<SubjectNames> {
        joined_names(self.subject_names(), newer.subject_names())
    }

    pub fn set_subject_names(&mut self, names: Option<BTreeMap<String, String>>) {
        match self {
            Self::Single(grant) => grant.subject_names = names,
            Self::Alternatives(_) => {}
            Self::Batch(grant) => grant.subject_names = names,
        }
    }

    pub fn entry_path(&self, index: usize) -> String {
        match self {
            Self::Single(_) => "grant".to_owned(),
            Self::Alternatives(_) => format!("grant.alternatives[{index}]"),
            Self::Batch(_) => format!("grant.records[{index}]"),
        }
    }

    pub fn payloads(&self) -> Result<Vec<GrantPayload>, Refusal> {
        self.entries()
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                let path = self.entry_path(index);
                entry.payload_at(&path, &entry.record(&path)?)
            })
            .collect()
    }

    pub fn deadline(&self, now_ms: i64, ttl_ms: Option<i64>) -> Result<i64, Refusal> {
        let mut deadline = i64::MAX;
        for (index, entry) in self.entries().iter().enumerate() {
            deadline = deadline.min(entry.deadline_at(&self.entry_path(index), now_ms, ttl_ms)?);
        }
        if let Self::Alternatives(grant) = self {
            if let Some(encoded) = &grant.local_statement_b64url {
                let expiry = local_statement(encoded)?.expires_at_ms() as i64;
                if expiry <= now_ms || ttl_ms.is_some_and(|ttl| now_ms.saturating_add(ttl) > expiry)
                {
                    return Err(invalid(
                        "grant.local_statement_b64url.request_expires_at_ms",
                        "has passed or precedes the filed expiry",
                    ));
                }
                deadline = deadline.min(expiry);
            }
        }
        Ok(deadline)
    }

    /// The statement of the local choices. It names the secret, its places and the
    /// chat that asked.
    pub fn asking_statement(&self) -> Option<Statement> {
        let Self::Alternatives(grant) = self else {
            return None;
        };
        local_statement(grant.local_statement_b64url.as_deref()?).ok()
    }

    pub(crate) fn asking_scope(&self) -> Option<Scope> {
        match self.asking_statement()?.body() {
            Body::AgentSecret(body) => Some(body.scope.clone()),
            _ => None,
        }
    }

    /// The hour of this choice, if it is the one that starts with the yes.
    pub fn chosen_hour(&self, choice: &str) -> Option<&GrantHour> {
        let Self::Alternatives(grant) = self else {
            return None;
        };
        let id = choice.strip_prefix("grant:")?;
        grant.hour.as_ref().filter(|hour| hour.grant_id == id)
    }

    /// The grant id of the alternative that says what this choice allows.
    pub fn shown_alternative<'a>(&'a self, choice: &'a str) -> Option<&'a str> {
        match self.chosen_hour(choice) {
            Some(hour) => Some(&hour.from),
            None => choice.strip_prefix("grant:"),
        }
    }

    /// The signature of an answer that chooses the hour, and the time of the yes.
    pub fn hour_signature(
        &self,
        hour: &GrantHour,
        params: &Value,
    ) -> Result<(GrantSignature, i64), Refusal> {
        let issued_at_ms = params["issuedAtMs"].as_i64().ok_or_else(|| {
            invalid_answer("an hour from the yes requires issuedAtMs, the time of the yes")
        })?;
        // Only the id counts here: the record is built when the answer is saved.
        let things = SignedThings {
            records: vec![(hour.grant_id.clone(), &self.entries()[0])],
            vault_envelope: false,
        };
        match CardSignatures::parse(params, &things)? {
            CardSignatures::Each(signature) => Ok((signature, issued_at_ms)),
            CardSignatures::List { .. } => unreachable!("one record takes no list"),
        }
    }

    /// The record of this card's hour for a yes at `issued_at_ms`. `None` if that is
    /// before the record it is built from, or no time at all.
    pub fn hour_record(&self, issued_at_ms: i64) -> Result<Option<GrantCardBody>, Refusal> {
        let Self::Alternatives(grant) = self else {
            return Err(invalid("grant.hour", "requires alternatives"));
        };
        grant.hour_record(issued_at_ms)
    }

    pub fn grant_ids(&self) -> Result<Vec<String>, Refusal> {
        self.entries()
            .iter()
            .enumerate()
            .map(|(index, entry)| Ok(entry.record(&self.entry_path(index))?.id))
            .collect()
    }

    /// What this choice signs, in filing order. A card with a single record
    /// signs that record by itself, so it has nothing here.
    pub fn signed_things(&self, choice: &str) -> Result<SignedThings<'_>, Refusal> {
        if !(self.batch() && choice == "approve"
            || self.alternatives() && choice.starts_with("grant:"))
        {
            return Ok(SignedThings::default());
        }
        let records = self
            .grant_ids()?
            .into_iter()
            .zip(self.entries())
            .filter(|(id, _)| self.batch() || choice.strip_prefix("grant:") == Some(id))
            .collect();
        Ok(SignedThings {
            records,
            vault_envelope: false,
        })
    }
}

fn entries(body: &Value, key: &str, min: usize, max: usize) -> Result<Vec<GrantCardBody>, Refusal> {
    body.as_array()
        .filter(|entries| (min..=max).contains(&entries.len()))
        .ok_or_else(|| {
            invalid(
                &format!("grant.{key}"),
                format!("expected {min}–{max} entries"),
            )
        })?
        .iter()
        .enumerate()
        .map(|(index, entry)| decode_entry(entry, &format!("grant.{key}[{index}]")))
        .collect()
}

pub(super) fn decode(
    grant: &Value,
) -> Result<(GrantRequest, Vec<GrantPayload>, Vec<Value>), Refusal> {
    let fields = grant
        .as_object()
        .ok_or_else(|| invalid("grant", "expected an object"))?;
    let allowed: &[&str] = if fields.contains_key("records") {
        &["records", "subject_names"]
    } else if fields.contains_key("alternatives") {
        &[
            "alternatives",
            "local_choices",
            "local_statement_b64url",
            "hour",
        ]
    } else {
        // Keep the original refusal for a single record's closed object.
        if !fields.contains_key("local_choices") && !fields.contains_key("local_statement_b64url") {
            super::closed(
                grant,
                "grant",
                &["record_b64url", "payload_b64url", "subject_names"],
            )?;
        }
        &["record_b64url", "payload_b64url", "subject_names"]
    };
    if let Some(key) = fields.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(invalid(
            &format!("grant.{key}"),
            "unknown or incompatible member",
        ));
    }
    let mut request = if let Some(batch) = fields.get("records") {
        GrantRequest::Batch(GrantBatch {
            records: entries(batch, "records", 2, MAX_DIGESTS)?,
            subject_names: None,
        })
    } else if let Some(alternatives) = fields.get("alternatives") {
        let local_choices = choices(fields.get("local_choices"))?;
        let local_statement_b64url = match (
            local_choices.is_empty(),
            fields.get("local_statement_b64url"),
        ) {
            (true, None) => None,
            (false, Some(Value::String(encoded))) => Some(encoded.clone()),
            _ => {
                return Err(invalid(
                    "grant.local_statement_b64url",
                    "required with local_choices and forbidden without it",
                ))
            }
        };
        GrantRequest::Alternatives(GrantAlternatives {
            alternatives: entries(alternatives, "alternatives", 1, 3)?,
            local_choices,
            local_statement_b64url,
            hour: fields.get("hour").map(decode_hour).transpose()?,
        })
    } else {
        let mut entry = fields.clone();
        entry.remove("subject_names");
        GrantRequest::Single(decode_entry(&Value::Object(entry), "grant")?)
    };
    let mut payloads = request.payloads()?;
    let names = subject_names(
        fields.get("subject_names"),
        "grant.subject_names",
        &payloads,
    )?;
    match &mut request {
        GrantRequest::Single(grant) => grant.subject_names = names,
        GrantRequest::Batch(grant) => grant.subject_names = names,
        GrantRequest::Alternatives(_) => {}
    }
    let mut options = match &request {
        GrantRequest::Alternatives(grant) => {
            let options = alternative_options(grant, &payloads)?;
            // The common rows describe the same access regardless of duration.
            payloads.truncate(1);
            options
        }
        GrantRequest::Batch(_) => {
            validate_batch(&payloads)?;
            vec![json!({"id":"approve", "label":"Approve", "effect":"grant"})]
        }
        GrantRequest::Single(_) => {
            vec![json!({"id":"approve", "label":"Approve", "effect":"grant"})]
        }
    };
    options.push(json!({"id":"decline", "label":"Decline", "effect":"decline"}));
    Ok((request, payloads, options))
}

/// The shape is checked here, so a guard's mistake shows in its own tests. The
/// text of a name is not: a card must not get lost over a name that can't be
/// shown, and then shows the id.
pub(crate) fn subject_names(
    value: Option<&Value>,
    field: &str,
    payloads: &[GrantPayload],
) -> Result<Option<BTreeMap<String, String>>, Refusal> {
    let Some(value) = value else {
        return Ok(None);
    };
    let names = BTreeMap::<String, String>::deserialize(value)
        .map_err(|_| invalid(field, "expected a map of names by subject id"))?;
    // A secret's name is part of the signed payload, so nothing may replace it.
    let subjects: BTreeSet<_> = payloads
        .iter()
        .flat_map(GrantPayload::rows)
        .map(Row::subject)
        .filter(|subject| subject.kind != SubjectKind::Secret)
        .map(|subject| subject.id.as_str())
        .collect();
    if let Some(id) = names.keys().find(|id| !subjects.contains(id.as_str())) {
        return Err(invalid(
            &format!("{field}.{id}"),
            "names no bot, saved key or other subject of this card",
        ));
    }
    Ok(Some(names))
}

/// The choices that count on this computer only, in the order of the card. Their time
/// runs from the person's yes, which the envelope is signed with.
const LOCAL_CHOICES: [(&str, &str); 2] = [("once", "Once"), ("session", "For a day")];

fn decode_hour(value: &Value) -> Result<GrantHour, Refusal> {
    super::closed(value, "grant.hour", &["grant_id", "from"])?;
    let id = |key: &str| {
        value[key]
            .as_str()
            .filter(|id| {
                id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
            .map(str::to_owned)
            .ok_or_else(|| {
                invalid(
                    &format!("grant.hour.{key}"),
                    "expected 32 lowercase hex characters",
                )
            })
    };
    Ok(GrantHour {
        grant_id: id("grant_id")?,
        from: id("from")?,
    })
}

fn choices(value: Option<&Value>) -> Result<Vec<String>, Refusal> {
    let Some(value) = value else {
        return Ok(vec![]);
    };
    let array = value
        .as_array()
        .filter(|a| (1..=LOCAL_CHOICES.len()).contains(&a.len()))
        .ok_or_else(|| invalid("grant.local_choices", "expected one or two local choices"))?;
    let mut seen = Vec::new();
    for (index, item) in array.iter().enumerate() {
        let choice = item
            .as_str()
            .filter(|id| LOCAL_CHOICES.iter().any(|(known, _)| known == id) && !seen.contains(id))
            .ok_or_else(|| {
                invalid(
                    &format!("grant.local_choices[{index}]"),
                    "expected a distinct once or session choice",
                )
            })?;
        seen.push(choice);
    }
    Ok(LOCAL_CHOICES
        .iter()
        .map(|(id, _)| *id)
        .filter(|id| seen.contains(id))
        .map(str::to_owned)
        .collect())
}

fn validate_batch(payloads: &[GrantPayload]) -> Result<(), Refusal> {
    let mut ids = BTreeSet::new();
    let mut computers = BTreeSet::new();
    let mut rows = 0;
    let mut bytes = 0;
    for (index, payload) in payloads.iter().enumerate() {
        let error = |field, message| {
            invalid(
                &format!("grant.records[{index}].payload_b64url.{field}"),
                message,
            )
        };
        if !ids.insert(payload.grant_id()) {
            return Err(error("grant_id", "repeats an earlier grant id"));
        }
        if payload.decision() != payloads[0].decision() {
            return Err(error("decision", "must match the first record"));
        }
        // Apps can review several records at once only on the page for keeping
        // existing access, so nobody could approve another batch.
        if payload.decision() != Decision::KeepExisting {
            return Err(error("decision", "a batch must be keep_existing"));
        }
        rows += payload.rows().len();
        if rows > 64 {
            return Err(error("rows", "batch exceeds 64 rows"));
        }
        computers.extend(payload.computers());
        if computers.len() > 64 {
            return Err(error("computers", "batch exceeds 64 distinct computers"));
        }
        bytes += payload.canonical_bytes().len();
        if bytes > 262_144 {
            return Err(invalid(
                &format!("grant.records[{index}].payload_b64url"),
                "batch exceeds 262144 decoded payload bytes",
            ));
        }
    }
    Ok(())
}

const HEAD_ONLY: &str = "Covers only this Fonso, not its workers.";
const HEAD_AND_WORKERS: &str = "Covers the Fonso and all its workers.";

fn alternate_row_difference(first: &Row, row: &Row) -> Option<&'static str> {
    fn agent(row: &Row) -> &str {
        match row.holder() {
            Holder::Agent { agent_id, .. } => agent_id,
            _ => unreachable!("alternative holder checked"),
        }
    }
    let fields = [
        (agent(first) == agent(row), "holder.agent_id"),
        (first.subject() == row.subject(), "subject"),
        (first.actions() == row.actions(), "actions"),
        (first.groups() == row.groups(), "groups"),
        (first.resource() == row.resource(), "resource"),
        (first.methods() == row.methods(), "methods"),
    ];
    fields
        .into_iter()
        .find_map(|(equal, name)| (!equal).then_some(name))
}

fn alternative_options(
    grant: &GrantAlternatives,
    payloads: &[GrantPayload],
) -> Result<Vec<Value>, Refusal> {
    let first = &payloads[0];
    let mut ids = BTreeSet::new();
    let mut variants = BTreeSet::new();
    let mut backed = Vec::new();
    for (index, (entry, payload)) in grant.alternatives.iter().zip(payloads).enumerate() {
        let path = format!("grant.alternatives[{index}]");
        let payload_error =
            |field: &str, message| invalid(&format!("{path}.payload_b64url.{field}"), message);
        let record = entry.record(&path)?;
        let baseline = grant.alternatives[0].record("grant.alternatives[0]")?;
        for (equal, field) in [
            (record.issuer == baseline.issuer, "issuer"),
            (record.fleet_id == baseline.fleet_id, "fleet_id"),
        ] {
            if !equal {
                return Err(invalid(
                    &format!("{path}.record_b64url.{field}"),
                    "must match the first alternative",
                ));
            }
        }
        if !ids.insert(payload.grant_id()) {
            return Err(payload_error("grant_id", "repeats an earlier grant id"));
        }
        for (equal, field) in [
            (payload.kind() == first.kind(), "kind"),
            (payload.issuer() == first.issuer(), "issuer"),
            (payload.decision() == first.decision(), "decision"),
            (payload.computers() == first.computers(), "computers"),
            (payload.replaces() == first.replaces(), "replaces"),
            (payload.rows().len() == first.rows().len(), "rows"),
        ] {
            if !equal {
                return Err(payload_error(field, "must match the first alternative"));
            }
        }
        let duration = match payload.expires_at_ms() {
            None => GrantDuration::Lasting,
            Some(expiry)
                if u64::try_from(expiry).ok() == record.issued_at_ms.checked_add(3_600_000) =>
            {
                GrantDuration::Hour
            }
            Some(_) => {
                return Err(payload_error(
                    "expires_at_ms",
                    "must be one hour after issued_at_ms or null",
                ))
            }
        };
        let mut coverage = None;
        for (row_index, row) in payload.rows().iter().enumerate() {
            if row.subject().kind != SubjectKind::Secret {
                return Err(payload_error(
                    &format!("rows[{row_index}].subject.kind"),
                    "expected a secret",
                ));
            }
            let Holder::Agent {
                agent_id,
                workers: Some(workers),
            } = row.holder()
            else {
                return Err(payload_error(
                    &format!("rows[{row_index}].holder"),
                    "expected an agent holder with worker coverage",
                ));
            };
            if let Some((head, includes_workers)) = coverage {
                if head != agent_id {
                    return Err(payload_error(
                        &format!("rows[{row_index}].holder.agent_id"),
                        "must match the first row",
                    ));
                }
                if includes_workers != *workers {
                    return Err(payload_error(
                        &format!("rows[{row_index}].holder.workers"),
                        "must match the first row",
                    ));
                }
            }
            coverage = Some((agent_id, *workers));
            if let Some(field) = alternate_row_difference(&first.rows()[row_index], row) {
                return Err(payload_error(
                    &format!("rows[{row_index}].{field}"),
                    "must match the first alternative",
                ));
            }
        }
        let (_, workers) = coverage.expect("decoded payload has rows");
        if !variants.insert((duration, workers)) {
            return Err(payload_error(
                "expires_at_ms",
                "duration and workers repeat an earlier alternative",
            ));
        }
        backed.push(((duration, workers), json!({
            "id": format!("grant:{}", payload.grant_id()),
            "label": match duration { GrantDuration::Hour => "For an hour", GrantDuration::Lasting => "Until you revoke it" },
            "effect": "grant", "detail": if workers { HEAD_AND_WORKERS } else { HEAD_ONLY },
            "grant_id": payload.grant_id(), "duration": duration, "workers": workers,
        })));
    }
    if let Some(hour) = &grant.hour {
        if ids.contains(hour.grant_id.as_str()) {
            return Err(invalid(
                "grant.hour.grant_id",
                "repeats the grant id of an alternative",
            ));
        }
        if variants
            .iter()
            .any(|(duration, _)| *duration == GrantDuration::Hour)
        {
            return Err(invalid(
                "grant.hour",
                "can't stand beside an alternative that lasts an hour",
            ));
        }
        // Build the record once with the base's own time. If that works, only the time
        // of the yes can still be wrong.
        grant.hour_record(grant.hour_base()?.1.issued_at_ms as i64)?;
        backed.push((
            (GrantDuration::Hour, false),
            json!({
                "id": format!("grant:{}", hour.grant_id), "label": "For an hour", "effect": "grant",
                "detail": HEAD_ONLY, "grant_id": hour.grant_id, "duration": GrantDuration::Hour,
                "workers": false,
            }),
        ));
    }
    if let Some(encoded) = &grant.local_statement_b64url {
        validate_local_statement(encoded, &grant.local_choices, first)?;
    }
    backed.sort_by_key(|(variant, _)| *variant);
    let local = LOCAL_CHOICES
        .iter()
        .filter(|(id, _)| grant.local_choices.iter().any(|choice| choice == id));
    Ok(local
        .map(|(id, label)| {
            json!({
                "id": id, "label": label, "detail": HEAD_ONLY, "effect": "grant",
            })
        })
        .chain(backed.into_iter().map(|(_, option)| option))
        .collect())
}

/// Read the statement of the local choices, which must be a fleet statement for
/// a saved secret.
fn local_statement(encoded: &str) -> Result<Statement, Refusal> {
    let refusal = |problem: &str| invalid("grant.local_statement_b64url", problem);
    Err(match Statement::decode_retained(encoded) {
        Ok(Retained { statement, .. }) if matches!(statement.body(), Body::AgentSecret(body) if body.version == 4) =>
        {
            return Ok(statement);
        }
        Ok(_) | Err(StatementError::UnknownVersion) => Refusal::new(
            "elicitation_invalid_params",
            "grant.local_statement_b64url: expected ck-secret-use-statement/v4",
        )
        .reason("statement_invalid"),
        Err(StatementError::NotCanonical) => {
            refusal("bytes must equal their canonical JSON encoding")
        }
        Err(StatementError::Rules(problem)) => refusal(problem),
        // Every member reads, but they contradict each other or the version.
        Err(StatementError::Form | StatementError::Durations) => {
            refusal(&secret_use::invalid().message)
        }
        Err(_) => refusal("expected a canonical secret-use statement"),
    })
}

fn validate_local_statement(
    encoded: &str,
    choices: &[String],
    payload: &GrantPayload,
) -> Result<(), Refusal> {
    let read = local_statement(encoded)?;
    SecretUse {
        items: vec![SecretUseItem {
            request_id: read.request_id().to_owned(),
            statement_b64url: encoded.to_owned(),
        }],
    }
    .statements()
    .map_err(|error| invalid("grant.local_statement_b64url", error.message))?;
    let error = |field, message| invalid(&format!("grant.local_statement_b64url.{field}"), message);
    let Body::AgentSecret(statement) = read.body() else {
        unreachable!("`local_statement` reads only these")
    };
    if !choices.iter().all(|choice| {
        statement
            .durations
            .iter()
            .any(|duration| duration.as_str() == choice)
    }) {
        return Err(error("durations", "must include every listed local choice"));
    }
    if statement.scope.kind != "head" || statement.coverage != Coverage::Scope {
        return Err(error(
            "scope",
            "expected a statement scoped to the head alone",
        ));
    }
    let written: Value = serde_json::from_slice(read.bytes()).expect("a read statement is JSON");
    for row in payload.rows() {
        let Holder::Agent { agent_id, .. } = row.holder() else {
            unreachable!("validated alternative")
        };
        if statement.agent_id.as_ref() != Some(agent_id) {
            return Err(error("agent_id", "must match the alternatives' holder"));
        }
        let destination = row
            .subject()
            .destination
            .as_ref()
            .expect("validated secret row");
        if statement.secret.name != row.subject().id
            || statement.secret.kind != destination.kind.as_str()
        {
            return Err(error("secret", "must match the alternatives' secret"));
        }
        if statement.sign_in != payload.requires_sign_in_feature() {
            return Err(error("sign_in", "must match the alternatives' action"));
        }
        if written.get("use") != Some(&destination.r#use) || destination.machine_id.is_some() {
            return Err(error(
                "use",
                "must match the alternatives' secret destination",
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GrantLocalAnswer {
    pub envelope_b64url: String,
    pub signature_b64url: String,
}

impl GrantAlternatives {
    /// The alternative that the hour is built from, and its record.
    fn hour_base(&self) -> Result<(&GrantCardBody, Grant), Refusal> {
        let from = self.hour.as_ref().map(|hour| &hour.from);
        for (index, entry) in self.alternatives.iter().enumerate() {
            let record = entry.record(&format!("grant.alternatives[{index}]"))?;
            if Some(&record.id) == from {
                return Ok((entry, record));
            }
        }
        Err(invalid(
            "grant.hour.from",
            "names no alternative of this card",
        ))
    }

    fn hour_record(&self, issued_at_ms: i64) -> Result<Option<GrantCardBody>, Refusal> {
        let hour = self
            .hour
            .as_ref()
            .ok_or_else(|| invalid("grant.hour", "missing"))?;
        let (entry, base) = self.hour_base()?;
        let payload = entry.payload_at("grant.hour.from", &base)?;
        let (record, payload) = match hour_grant(&base, &payload, &hour.grant_id, issued_at_ms) {
            Ok(built) => built,
            Err(refusal) if refusal.field == "issued_at_ms" => return Ok(None),
            Err(refusal) => {
                return Err(invalid(
                    "grant.hour.from",
                    format!(
                        "an hour can't be built from this alternative: {}",
                        refusal.field
                    ),
                ))
            }
        };
        let record = Record::Grant(record)
            .canonical_bytes()
            .map_err(|refusal| invalid("grant.hour", refusal.code()))?;
        Ok(Some(GrantCardBody {
            record_b64url: URL_SAFE_NO_PAD.encode(record),
            payload_b64url: URL_SAFE_NO_PAD.encode(payload.canonical_bytes()),
            subject_names: None,
        }))
    }

    pub fn local_answer(
        &self,
        choice: &str,
        device: Option<&str>,
        params: &Value,
    ) -> Result<GrantLocalAnswer, Refusal> {
        let statement_b64url = self
            .local_statement_b64url
            .as_ref()
            .ok_or_else(|| invalid_answer("local choice requires a filed statement"))?;
        let statement = local_statement(statement_b64url)?;
        let envelope = params
            .get("envelope_b64url")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                invalid_answer("envelope_b64url is required for a paired local choice")
            })?;
        let signature = params
            .get("signature_b64url")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                invalid_answer("signature_b64url is required for a paired local choice")
            })?;
        let body = SecretUse {
            items: vec![SecretUseItem {
                request_id: statement.request_id().to_owned(),
                statement_b64url: statement_b64url.clone(),
            }],
        };
        let mut answer =
            body.answer_with_signature("allow", device, Some(envelope), Some(signature))?;
        // The metadata must match independently of the two top-level byte strings.
        let signed = GrantLocalAnswer {
            envelope_b64url: answer
                .envelope_b64url
                .take()
                .expect("signed answer retains envelope"),
            signature_b64url: answer
                .signature_b64url
                .take()
                .expect("signed answer retains signature"),
        };
        if answer.duration.as_deref() != Some(choice)
            || params.get("secretUseAnswer") != Some(&json!(answer))
        {
            return Err(invalid_answer(
                "secretUseAnswer must match the envelope and chosen duration",
            ));
        }
        Ok(signed)
    }
}
