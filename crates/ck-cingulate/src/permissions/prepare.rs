//! `permissions.prepare`: the exact records that a person signs on the Permissions
//! page, to confirm permissions on this computer or to end shared denials.
//!
//! The caller sends only ids and digests. Everything that gets signed comes from
//! the containers that the modules hold, read again for every call. Nothing is
//! stored on disk: until the signed records are published, nothing has changed.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_decode::{SignedDeny, SignedGrant};
use cingulate_grant::{
    deny_words, permission_lines, render, render_computers, render_deny, DenyHolder, GrantInput,
    GrantPayload, Holder, Name, Names, RowInput, SubjectKind,
};
use cingulate_store::HistoryDenial;
use cortexkit_causes::Phrase;
use cortexkit_fleet_records::{Computers, DenyLift, Grant, LiftedDeny, Record, MAX_DIGESTS};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::task::JoinSet;
use tokio::time::{timeout_at, Instant};

use super::{
    admit, provider_list, read_providers, ModuleList, PermissionsCallError, PROVIDER_TIMEOUT,
};
use crate::{
    checked_feature_declared, grant_card, invalid,
    permissions_fleet::{lower_hex, Fleet},
    permissions_sign::{self as sign, SharedDeny},
    text, Handler, Refusal, Reply, Stamp,
};

/// The module operation that returns the signed container of a listed row.
const RECORD: &str = "permissions.record";
/// The longest time that a permission may be under way to the other computers.
const DELIVERY_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// What is prepared here has to fit into one `fleet.record_publish` call once it
/// is signed. A person must not sign something that can't be sent afterwards.
const MAX_REPLY_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Action {
    Confirm,
    Lift,
}

struct Target<'a> {
    module: &'a str,
    id: &'a str,
    record_digest: &'a str,
}

fn parse(params: &Value) -> Result<(Action, Vec<Target<'_>>), Refusal> {
    let closed = |value: &Value, members: &[&str]| {
        value
            .as_object()
            .is_some_and(|fields| fields.keys().all(|key| members.contains(&key.as_str())))
    };
    if !closed(params, &["action", "clientFeatures", "targets"]) {
        return Err(invalid(
            "permissions.prepare takes only action, clientFeatures and targets",
        ));
    }
    if !checked_feature_declared(params, sign::FEATURE)? {
        return Err(crate::causes::missing_client_feature(
            "elicitation_invalid_request",
            "permissions.prepare requires clientFeatures permissions-sign",
        )
        .reason("request_shape"));
    }
    let action = match text(params, "action")? {
        "confirm" => Action::Confirm,
        "lift" => Action::Lift,
        _ => return Err(invalid("action must be confirm or lift")),
    };
    let targets = params["targets"]
        .as_array()
        .filter(|targets| (1..=MAX_DIGESTS).contains(&targets.len()))
        .ok_or_else(|| invalid("targets must hold 1 to 64 entries"))?;
    let mut parsed: Vec<Target<'_>> = Vec::new();
    for target in targets {
        if !closed(target, &["module", "id", "record_digest"]) {
            return Err(invalid("a target takes only module, id and record_digest"));
        }
        let target = Target {
            module: text(target, "module")?,
            id: text(target, "id")?,
            record_digest: text(target, "record_digest")?,
        };
        if !lower_hex(target.record_digest, 64) {
            return Err(invalid("record_digest must be a lowercase SHA-256"));
        }
        if parsed
            .iter()
            .any(|earlier| (earlier.module, earlier.id) == (target.module, target.id))
        {
            return Err(invalid("targets repeats a row"));
        }
        parsed.push(target);
    }
    Ok((action, parsed))
}

/// The clocks of a person's computers are rarely further apart than this. A lift that is
/// dated ahead by less counts at once everywhere.
const CLOCKS_DIFFER_MS: u64 = 60_000;

/// Why a target can't be prepared. A reply names one reason, the first of these
/// that applies, with every target that has it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Problem {
    NotAProvider,
    Unreachable,
    /// The row is gone, or it isn't any more what the person saw.
    Changed,
    /// The module lists a denial whose signed record it doesn't have yet.
    NotReady,
    /// The device that wrote the denial had a clock that was ahead. The denial counts
    /// at once, but its lift may not be older and so would count only from this time.
    DatedAhead(u64),
}

impl Problem {
    fn code(self) -> &'static str {
        match self {
            Self::NotAProvider => "not_a_provider",
            Self::Unreachable => "module_unreachable",
            Self::Changed => "row_changed",
            Self::NotReady => "record_not_ready",
            Self::DatedAhead(_) => "dated_ahead",
        }
    }

    fn reply(self, targets: &[Target<'_>], indices: impl IntoIterator<Item = usize>) -> Value {
        let named: Vec<_> = indices
            .into_iter()
            .map(|index| json!({"module":targets[index].module,"id":targets[index].id}))
            .collect();
        let mut reply = json!({"outcome":"refused","code":self.code(),"targets":named});
        if let Self::DatedAhead(from_ms) = self {
            reply["from_ms"] = json!(from_ms);
        }
        reply
    }
}

/// The shared record that a listed row belongs to, as the row describes it.
struct RowRecord {
    id: String,
    row_key: String,
    computers: Computers,
}

impl From<SharedDeny> for RowRecord {
    fn from(deny: SharedDeny) -> Self {
        Self {
            id: deny.deny_id,
            row_key: deny.row_key,
            computers: deny.computers,
        }
    }
}

/// The record of a row that `action` fits and that is still the reviewed one.
fn reviewed(action: Action, rows: &[Value], target: &Target<'_>) -> Option<RowRecord> {
    let row = rows.iter().find(|row| row["id"] == target.id)?;
    let (digest, record) = match action {
        Action::Confirm => {
            let fleet = Fleet::from_row(row).filter(|_| sign::waits_for_check(row))?;
            let record = RowRecord {
                id: fleet.grant_id,
                row_key: fleet.row_key,
                computers: Computers::Listed(fleet.computers),
            };
            (fleet.record_digest, record)
        }
        Action::Lift => {
            let deny = SharedDeny::from_row(row)?;
            (deny.record_digest.clone(), deny.into())
        }
    };
    (digest == target.record_digest).then_some(record)
}

/// A container that a module holds, decoded and checked by itself.
enum Held {
    Grant(Grant, GrantPayload),
    Deny(SignedDeny),
}

impl Held {
    fn decode(action: Action, container: &[u8]) -> Result<(String, Self), Refusal> {
        Ok(match action {
            Action::Confirm => {
                let grant = SignedGrant::decode(container)?;
                let held = Self::Grant(grant.record()?, grant.payload()?);
                (grant.record_digest, held)
            }
            Action::Lift => {
                let deny = SignedDeny::decode(container)?;
                (deny.record_digest.clone(), Self::Deny(deny))
            }
        })
    }

    /// Whether the row is one of this container, and the module lists what it
    /// enforces itself.
    fn holds(&self, module: &str, row: &RowRecord) -> bool {
        let (id, issuer, computers, mut keys): (_, _, _, Box<dyn Iterator<Item = &str>>) =
            match self {
                Self::Grant(record, payload) => (
                    &record.id,
                    &record.issuer,
                    &record.computers,
                    Box::new(payload.rows().iter().map(|row| row.row_key())),
                ),
                Self::Deny(deny) => (
                    &deny.record.id,
                    &deny.record.issuer,
                    &deny.record.computers,
                    Box::new(deny.payload.rows().iter().map(|row| row.row_key())),
                ),
            };
        *id == row.id
            && issuer == module
            && *computers == row.computers
            && keys.any(|key| key == row.row_key)
    }

    fn ended(&self, now_ms: i64) -> bool {
        matches!(self, Self::Grant(_, payload)
            if payload.expires_at_ms().is_some_and(|at| at <= now_ms))
    }

    /// The date of a denial that can't be lifted yet.
    fn dated_ahead(&self, now_ms: i64) -> Option<u64> {
        let Self::Deny(deny) = self else { return None };
        let issued_at_ms = deny.record.issued_at_ms;
        (issued_at_ms > now_ms.max(0) as u64 + CLOCKS_DIFFER_MS).then_some(issued_at_ms)
    }

    fn agent_ids(&self, ids: &mut BTreeSet<String>) {
        match self {
            Self::Grant(_, payload) => grant_card::payload_agent_ids(payload, ids),
            Self::Deny(deny) => {
                ids.extend(
                    deny.payload
                        .rows()
                        .iter()
                        .filter_map(|row| match row.holder() {
                            DenyHolder::Agent { agent_id } => Some(agent_id.clone()),
                            _ => None,
                        }),
                )
            }
        }
    }

    fn project_roots(&self, roots: &mut BTreeSet<String>) {
        match self {
            Self::Grant(_, payload) => {
                roots.extend(payload.rows().iter().filter_map(|row| match row.holder() {
                    Holder::Project { project_root } => Some(project_root.clone()),
                    _ => None,
                }))
            }
            Self::Deny(deny) => {
                roots.extend(
                    deny.payload
                        .rows()
                        .iter()
                        .filter_map(|row| match row.holder() {
                            DenyHolder::Project { project_root } => Some(project_root.clone()),
                            _ => None,
                        }),
                )
            }
        }
    }

    fn machine_ids(&self, ids: &mut BTreeSet<String>) {
        match self {
            Self::Grant(_, payload) => grant_card::payload_machine_ids(payload, ids),
            Self::Deny(deny) => {
                if let Computers::Listed(listed) = &deny.record.computers {
                    ids.extend(listed.iter().cloned());
                }
            }
        }
    }

    /// The subjects that a module may name. A secret's name is part of what is
    /// signed, so nothing may stand in its place.
    fn names_subject(&self, id: &str) -> bool {
        let named = |kind, subject: &str| kind != SubjectKind::Secret && subject == id;
        match self {
            Self::Grant(_, payload) => payload
                .rows()
                .iter()
                .any(|row| named(row.subject().kind, &row.subject().id)),
            Self::Deny(deny) => deny
                .payload
                .rows()
                .iter()
                .any(|row| named(row.subject().kind, &row.subject().id)),
        }
    }
}

/// A module's answer for one record.
pub(super) struct Read {
    held: Held,
    subject_names: BTreeMap<String, String>,
}

impl Read {
    pub(super) fn history_denial(&self) -> Option<HistoryDenial<'_>> {
        let Held::Deny(deny) = &self.held else {
            return None;
        };
        Some(HistoryDenial {
            payload: &deny.payload,
            subject_names: &self.subject_names,
        })
    }

    pub(super) fn issued_by(&self, module: &str) -> bool {
        matches!(&self.held, Held::Deny(deny) if deny.record.issuer == module)
    }

    pub(super) fn holds_denial(&self, module: &str, row: &SharedDeny) -> bool {
        matches!(&self.held, Held::Deny(deny) if deny.record_digest == row.record_digest)
            && self.held.holds(module, &row.clone().into())
    }

    pub(super) fn denial_lines(&self, names: &Names) -> BTreeMap<String, (String, Option<Phrase>)> {
        let Held::Deny(deny) = &self.held else {
            return BTreeMap::new();
        };
        let names = grant_card::with_subject_names(names, Some(&self.subject_names));
        render_deny(&deny.payload, &names)
            .rows
            .into_iter()
            .zip(deny_words(&deny.payload, &names))
            .map(|(row, phrase)| (row.row_key, (row.line, phrase)))
            .collect()
    }
}

pub(super) async fn read_record(
    runtime: &dyn super::PermissionsRuntime,
    action: Action,
    module: &str,
    id: &str,
    digest: &str,
    deadline: Instant,
) -> Result<Read, Problem> {
    let reply = timeout_at(deadline, runtime.call(module, RECORD, json!({"id":id}))).await;
    match reply {
        Ok(Ok(reply)) => read_reply(action, module, digest, &reply),
        Ok(Err(PermissionsCallError::Refused(refusal))) if refusal.code == "not_found" => {
            Err(not_found(action))
        }
        _ => Err(Problem::Unreachable),
    }
}

/// What it means that a module lists a row but has no record for it. A denial counts on
/// its own computer from the moment that somebody says it, and its signed record comes
/// back a little later. A permission is listed because of its record.
fn not_found(action: Action) -> Problem {
    match action {
        Action::Confirm => Problem::Changed,
        Action::Lift => Problem::NotReady,
    }
}

fn read_reply(action: Action, module: &str, digest: &str, reply: &Value) -> Result<Read, Problem> {
    if reply["outcome"] == "not_found" {
        return Err(not_found(action));
    }
    let held = reply["container_b64url"]
        .as_str()
        .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
        .ok_or("no container")
        .and_then(|bytes| Held::decode(action, &bytes).map_err(|refusal| refusal.code));
    let held = match held {
        Ok((found, held)) if found == digest => held,
        // It was replaced between the two reads.
        Ok(_) => return Err(Problem::Changed),
        Err(cause) => {
            tracing::warn!(module, cause, "module holds an unreadable shared record");
            return Err(Problem::Changed);
        }
    };
    let names = match reply.get("subject_names") {
        None => BTreeMap::new(),
        Some(names) => serde_json::from_value(names.clone()).unwrap_or_else(|_| {
            tracing::warn!(module, "ignored malformed subject names of a shared record");
            BTreeMap::new()
        }),
    };
    let subject_names = names
        .into_iter()
        .filter(|(id, name): &(String, String)| {
            held.names_subject(id) && grant_card::fit_to_show(name)
        })
        .collect();
    Ok(Read {
        held,
        subject_names,
    })
}

/// The id of the permission that confirms the record with this digest. It is the
/// same on every device and computer, so somebody who confirms on two devices at once
/// makes one permission. Otherwise a removal of one would leave the other in force.
fn confirm_id(record_digest: &str) -> String {
    let digest = Sha256::digest(format!("ck-confirm/v1:{record_digest}"));
    format!("{digest:x}")[..32].to_owned()
}

/// The same permission under a new id, to be signed after "Verify it's you".
fn confirmed(
    record: &Grant,
    payload: &GrantPayload,
    record_digest: &str,
    now_ms: i64,
) -> Result<(Vec<u8>, GrantPayload), cingulate_grant::Refusal> {
    // Where the old permission still waits, it never replaced anything. Without the
    // ids that it names, those permissions would stay in force there beside the
    // confirmation.
    let replaces: BTreeSet<_> = payload
        .replaces()
        .iter()
        .chain([&record.id])
        .cloned()
        .collect();
    // The clock of the computer that wrote the old permission may be ahead. A removal
    // of a whole subject ends only what is older than itself. Dated between the two, it
    // would end the confirmation and spare the permission that was confirmed.
    let issued_at_ms = record.issued_at_ms.max(now_ms.max(0) as u64);
    let payload = GrantPayload::encode(
        GrantInput {
            grant_id: confirm_id(record_digest),
            issuer: payload.issuer().into(),
            decision: payload.decision(),
            rows: payload
                .rows()
                .iter()
                .map(|row| RowInput {
                    holder: row.holder().clone(),
                    subject: row.subject().clone(),
                    resource: row.resource().cloned(),
                    actions: row.actions().to_vec(),
                    groups: row.groups().to_vec(),
                    methods: row.methods().map(<[_]>::to_vec),
                })
                .collect(),
            computers: payload.computers().to_vec(),
            expires_at_ms: payload.expires_at_ms(),
            replaces: replaces.into_iter().collect(),
        },
        i64::try_from(issued_at_ms).unwrap_or(i64::MAX),
    )?;
    let record = Record::Grant(Grant {
        id: payload.grant_id().into(),
        fleet_id: record.fleet_id.clone(),
        issuer: record.issuer.clone(),
        computers: record.computers.clone(),
        payload_digest: payload.payload_digest(),
        issued_at_ms,
        deliver_until_ms: issued_at_ms + DELIVERY_MS,
    });
    Ok((canonical(&record), payload))
}

fn canonical(record: &Record) -> Vec<u8> {
    record
        .canonical_bytes()
        .expect("a record made of checked parts is valid")
}

/// The denials that one lift ends. It addresses the same computers as they do:
/// another computer would wait forever for a denial that it never gets.
fn group_denies(denies: Vec<&SignedDeny>) -> Vec<Vec<&SignedDeny>> {
    let scope = |deny: &SignedDeny| {
        let record = &deny.record;
        (
            record.fleet_id.clone(),
            record.issuer.clone(),
            record.computers.clone(),
        )
    };
    let mut groups: Vec<Vec<&SignedDeny>> = Vec::new();
    for deny in denies {
        let group = groups.iter_mut().find(|group| {
            scope(group[0]) == scope(deny)
                // One lift can't name two records with one id.
                && group.iter().all(|other| other.record.id != deny.record.id)
        });
        match group {
            Some(group) => group.push(deny),
            None => groups.push(vec![deny]),
        }
    }
    for group in &mut groups {
        group.sort_by(|one, other| one.record.id.cmp(&other.record.id));
    }
    groups
}

/// The record that ends these denials, which stand in the order of their ids.
fn lift(id: String, denies: &[&SignedDeny], now_ms: i64) -> Record {
    let first = &denies[0].record;
    Record::DenyLift(DenyLift {
        id,
        fleet_id: first.fleet_id.clone(),
        issuer: first.issuer.clone(),
        computers: first.computers.clone(),
        lifts: denies
            .iter()
            .map(|deny| LiftedDeny {
                deny_id: deny.record.id.clone(),
                deny_digest: deny.record_digest.clone(),
            })
            .collect(),
        // A lift that is older than its denial ends nothing, and the clock of the
        // computer that wrote the denial may be ahead.
        issued_at_ms: denies
            .iter()
            .map(|deny| deny.record.issued_at_ms)
            .fold(now_ms.max(0) as u64, u64::max),
    })
}

fn name_map(names: &BTreeMap<String, Name>) -> BTreeMap<&str, &str> {
    names
        .iter()
        .map(|(id, name)| (id.as_str(), name.name.as_str()))
        .collect()
}

impl Handler {
    pub(super) async fn prepare_signature(&self, stamp: &Stamp, params: &Value) -> Reply {
        admit(stamp, false)?;
        let (action, targets) = parse(params)?;
        let read = match self.read_records(action, &targets).await? {
            Ok(read) => read,
            Err((problem, named)) => return Ok(problem.reply(&targets, named)),
        };
        let names = self.record_names(&read).await;
        let now = self.inner.options.clock.now_ms();
        // A permission can end during the name lookup. Check at the time we
        // will issue the confirmation and name every target of the ended records.
        let ended: BTreeSet<_> = read
            .iter()
            .filter(|(_, read)| read.held.ended(now))
            .map(|(digest, _)| digest.as_str())
            .collect();
        if !ended.is_empty() {
            let indices = targets
                .iter()
                .enumerate()
                .filter_map(|(i, target)| ended.contains(target.record_digest).then_some(i));
            return Ok(Problem::Changed.reply(&targets, indices));
        }
        let mut records = Vec::new();
        let mut denies = Vec::new();
        for (digest, read) in &read {
            match &read.held {
                Held::Grant(old, old_payload) => {
                    let (record, payload) =
                        confirmed(old, old_payload, digest, now).map_err(|error| {
                            Refusal::new(
                                "elicitation_request_too_large",
                                format!("this permission can't be confirmed: {error}"),
                            )
                            .with_causes(crate::causes::entry(crate::causes::PERMISSION_TOO_LARGE))
                        })?;
                    records.push(json!({
                        "record_b64url":URL_SAFE_NO_PAD.encode(record),
                        "payload_b64url":URL_SAFE_NO_PAD.encode(payload.canonical_bytes()),
                        "card":render(&payload, &names),
                        "lines":permission_lines(&payload, &names),
                        // With it an app can check that the new record allows the same.
                        "confirms": {
                            "grant_id":old.id,
                            "record_b64url":URL_SAFE_NO_PAD
                                .encode(canonical(&Record::Grant(old.clone()))),
                            "payload_b64url":URL_SAFE_NO_PAD.encode(old_payload.canonical_bytes()),
                        },
                    }));
                }
                Held::Deny(deny) => denies.push(deny),
            }
        }
        for group in group_denies(denies) {
            let record = lift(self.random_record_id(), &group, now);
            let mut lines = Vec::new();
            let denies: Vec<_> = group
                .into_iter()
                .map(|deny| {
                    let own: Vec<_> = render_deny(&deny.payload, &names)
                        .rows
                        .into_iter()
                        .map(|row| row.line)
                        .collect();
                    lines.extend(own.iter().cloned());
                    json!({"deny_id":deny.record.id,"record_b64url":deny.record_b64url,
                        "payload_b64url":deny.payload_b64url,"lines":own})
                })
                .collect();
            records.push(
                json!({"record_b64url":URL_SAFE_NO_PAD.encode(canonical(&record)),
                "lines":lines,"denies":denies}),
            );
        }

        let mut machine_ids = BTreeSet::new();
        for (_, read) in &read {
            read.held.machine_ids(&mut machine_ids);
        }
        let machine_ids: Vec<_> = machine_ids.into_iter().collect();
        let computers: BTreeMap<_, _> = render_computers(&machine_ids, &names)
            .into_iter()
            .map(|computer| {
                let name = json!({"name":computer.name,"name_source":computer.name_source});
                (computer.machine_id, name)
            })
            .collect();
        let mut reply = json!({"records":records,"names":name_map(&names.agents),
            "computers":computers,"publish_accepts":["subject_names"]});
        if !names.subjects.is_empty() {
            reply["subject_names"] = json!(name_map(&names.subjects));
        }
        if reply.to_string().len() > MAX_REPLY_BYTES {
            return Err(Refusal::new(
                "elicitation_request_too_large",
                "these permissions are too long to be sent in one call; prepare fewer at once",
            )
            .with_causes(crate::causes::entry(crate::causes::TOO_MANY_PERMISSIONS)));
        }
        Ok(reply)
    }

    /// Read every row and its container again. The records come in the order in
    /// which the targets name them, each once, by digest. Otherwise the first
    /// problem comes back, with the places of all targets that have it.
    async fn read_records(
        &self,
        action: Action,
        targets: &[Target<'_>],
    ) -> Result<Result<Vec<(String, Arc<Read>)>, (Problem, Vec<usize>)>, Refusal> {
        let runtime = self.permissions_runtime();
        let list = ModuleList::read_for_page(runtime.as_ref(), &self.inner.grant_revokes).await?;
        let (order, modules_missing) = (list.order, list.incomplete());
        let (providers, _) = read_providers(list.catalog.list);

        let mut reads = JoinSet::new();
        for module in targets
            .iter()
            .map(|target| target.module)
            .collect::<BTreeSet<_>>()
        {
            let Some(&provider) = providers.get(module) else {
                continue;
            };
            let (runtime, inner, module) = (runtime.clone(), self.inner.clone(), module.to_owned());
            reads.spawn(async move {
                let list = provider_list(
                    runtime.as_ref(),
                    &inner,
                    &module,
                    provider,
                    json!({}),
                    order,
                )
                .await;
                (module, list.ok().map(|list| list.rows))
            });
        }
        let mut rows = BTreeMap::new();
        while let Some(read) = reads.join_next().await {
            let Ok((module, Some(read))) = read else {
                continue;
            };
            rows.insert(module, read);
        }

        let found: Vec<Result<RowRecord, Problem>> = targets
            .iter()
            .map(|target| match rows.get(target.module) {
                Some(rows) => reviewed(action, rows, target).ok_or(Problem::Changed),
                None if !providers.contains_key(target.module) && !modules_missing => {
                    Err(Problem::NotAProvider)
                }
                None => Err(Problem::Unreachable),
            })
            .collect();

        // One read for each record: several rows can belong to one.
        let mut calls = JoinSet::new();
        let mut asked = BTreeSet::new();
        for (target, found) in targets.iter().zip(&found) {
            if found.is_err() || !asked.insert((target.module, target.record_digest)) {
                continue;
            }
            let runtime = runtime.clone();
            let (module, digest) = (target.module.to_owned(), target.record_digest.to_owned());
            let id = target.id.to_owned();
            calls.spawn(async move {
                let deadline = Instant::now() + PROVIDER_TIMEOUT;
                let read =
                    read_record(runtime.as_ref(), action, &module, &id, &digest, deadline).await;
                ((module, digest), read)
            });
        }
        let mut records = BTreeMap::new();
        while let Some(read) = calls.join_next().await {
            if let Ok((key, read)) = read {
                records.insert(key, read);
            }
        }

        let now = self.inner.options.clock.now_ms();
        let problems: Vec<Option<Problem>> = targets
            .iter()
            .zip(&found)
            .map(|(target, found)| {
                let row = match found {
                    Ok(row) => row,
                    Err(problem) => return Some(*problem),
                };
                match records.get(&(target.module.to_owned(), target.record_digest.to_owned())) {
                    Some(Ok(read)) => {
                        let holds = read.held.holds(target.module, row);
                        if !holds {
                            tracing::warn!(
                                module = target.module,
                                "module listed a row that isn't in its shared record"
                            );
                        }
                        if !holds || read.held.ended(now) {
                            return Some(Problem::Changed);
                        }
                        read.held.dated_ahead(now).map(Problem::DatedAhead)
                    }
                    Some(Err(problem)) => Some(*problem),
                    None => Some(Problem::Unreachable),
                }
            })
            .collect();
        if let Some(first) = problems.iter().flatten().min().copied() {
            let named = problems
                .iter()
                .enumerate()
                .filter(|(_, problem)| problem.is_some_and(|it| it.code() == first.code()))
                .map(|(index, _)| index)
                .collect();
            // From the latest of their dates on, all of them can be lifted.
            let problem = (problems.iter().flatten())
                .filter(|it| it.code() == first.code())
                .max()
                .copied()
                .unwrap_or(first);
            return Ok(Err((problem, named)));
        }
        let records = targets
            .iter()
            .filter_map(|target| {
                let key = (target.module.to_owned(), target.record_digest.to_owned());
                let read = Arc::new(records.remove(&key)?.ok()?);
                if action == Action::Lift {
                    self.inner
                        .denial_records
                        .remember(key.clone(), order, read.clone());
                }
                Some((key.1, read))
            })
            .collect();
        Ok(Ok(records))
    }

    /// The names for the sentences and the cards. A missing name shows the id.
    async fn record_names(&self, records: &[(String, Arc<Read>)]) -> Names {
        let mut machine_ids = BTreeSet::new();
        let mut subjects = BTreeMap::new();
        for (_, read) in records {
            read.held.machine_ids(&mut machine_ids);
            for (id, name) in &read.subject_names {
                subjects.entry(id.clone()).or_insert(Name {
                    name: name.clone(),
                    source: "guard".into(),
                });
            }
        }
        let ((computers, _), mut names) = tokio::join!(
            self.lookup_grant_computers(machine_ids),
            self.record_holder_names(records.iter().map(|(_, read)| read.as_ref())),
        );
        names.computers = computers.computers;
        names.subjects = subjects;
        names
    }

    pub(super) async fn record_holder_names<'a>(
        &self,
        records: impl Iterator<Item = &'a Read>,
    ) -> Names {
        let mut agent_ids = BTreeSet::new();
        let mut roots = BTreeSet::new();
        for read in records {
            read.held.agent_ids(&mut agent_ids);
            read.held.project_roots(&mut roots);
        }
        let (agents, projects) = tokio::join!(self.lookup_grant_agents(agent_ids), async {
            if roots.is_empty() {
                return BTreeMap::new();
            }
            tokio::time::timeout(
                crate::access::NAMES_TIMEOUT,
                self.inner.options.resolver.project_names_by_root(roots),
            )
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|(_, name)| grant_card::fit_to_show(name))
            .map(|(root, name)| {
                (
                    root,
                    Name {
                        name,
                        source: "directory".into(),
                    },
                )
            })
            .collect()
        });
        Names {
            agents,
            projects,
            ..Names::default()
        }
    }

    fn random_record_id(&self) -> String {
        self.previews().random()[..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
}
