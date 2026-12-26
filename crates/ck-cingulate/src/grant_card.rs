use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

pub(super) use cingulate_decode::hidden_characters::grant_name_fits as fit_to_show;
use cingulate_decode::hidden_characters::MAX_NAME_CHARS;
use cingulate_decode::{
    grant_prompt, CardSignatures, FlowGrant, FlowInstallSecrets, GrantRequest, GrantSignature,
    Refusal, SignedThings,
};
use cingulate_grant::{render, GrantCard, GrantPayload, Holder, Name, Names};
use cingulate_store::{ElicitationRecord, State};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::time::Instant;

use crate::{option_grants, permissions_deny_check::hidden, signature_list, Handler, Shown, Stamp};

pub(super) const NAME_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Clone, Deserialize)]
pub(super) struct Computer {
    pub machine_id: String,
    pub fingerprint: String,
    pub name: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct ComputersRead {
    #[serde(rename = "self")]
    pub local: Computer,
    pub computers: Vec<Computer>,
}

/// Which grants a reader may see, so names are looked up only for those.
#[derive(Default)]
pub(super) struct NameReader {
    pub grant_cards: bool,
    pub groups: bool,
    pub secrets: bool,
    pub alternatives: bool,
    pub batch: bool,
    pub flow_install_grants: bool,
    pub option_grants: bool,
}

/// Every computer a payload names: its listed computers, an automation
/// holder's computer and a secret destination's computer.
pub(super) fn payload_machine_ids(payload: &GrantPayload, machine_ids: &mut BTreeSet<String>) {
    machine_ids.extend(payload.computers().iter().cloned());
    for row in payload.rows() {
        if let Holder::Flow { machine_id, .. } = row.holder() {
            machine_ids.insert(machine_id.clone());
        }
        if let Some(machine_id) = row
            .subject()
            .destination
            .as_ref()
            .and_then(|d| d.machine_id.as_ref())
        {
            machine_ids.insert(machine_id.clone());
        }
    }
}

/// Every agent that holds a row of a payload.
pub(super) fn payload_agent_ids(payload: &GrantPayload, agent_ids: &mut BTreeSet<String>) {
    for row in payload.rows() {
        if let Holder::Agent { agent_id, .. } = row.holder() {
            agent_ids.insert(agent_id.clone());
        }
    }
}

/// The person named this computer, so an odd or long name is made fit to show
/// instead of being replaced by an ID. Nothing left counts as no name.
pub(super) fn computer_name(name: &str) -> Option<String> {
    let mut shown: String = name.chars().filter(|&c| !hidden(c)).collect();
    if shown.trim().is_empty() {
        return None;
    }
    if let Some((end, _)) = shown.char_indices().nth(MAX_NAME_CHARS) {
        shown.truncate(end);
        shown.pop();
        shown.push('…');
    }
    Some(shown)
}

fn flow_secrets(record: &ElicitationRecord) -> Option<FlowInstallSecrets> {
    record
        .request
        .retained_flow_install_secrets()
        .ok()
        .flatten()
}

/// The grant entries of an automation install card; empty for other cards.
fn flow_grants(record: &ElicitationRecord) -> Vec<FlowGrant> {
    flow_secrets(record)
        .map(|body| body.grants)
        .unwrap_or_default()
}

impl Handler {
    /// Resolve grant display names outside the store lock. Computers come from
    /// Callosum and Fonsos from Agents and Projects; project and subject
    /// authorities can be added here when available. A missing name never
    /// changes what a card would grant.
    ///
    /// The second set holds the modules that read a signed list, looked up only
    /// for the cards that this read returns and that take one.
    pub(super) async fn grant_card_names(
        &self,
        method: &str,
        deadline: Instant,
        id: Option<&str>,
        reader: NameReader,
        stamp: &Stamp,
        params: &Value,
    ) -> Result<(Names, BTreeSet<String>), Refusal> {
        let now = self.inner.options.clock.now_ms();
        let records = match method {
            "consent.list_pending" => self.with_store(|store| store.pending_grants(now)).await?,
            "consent.answer" | "consent.get" | option_grants::PICKED if stamp.operator_surface => {
                self.with_store(|store| store.get_phone(id.expect("operator card id"), now))
                    .await?
                    .into_iter()
                    .collect()
            }
            _ => return Ok(Default::default()),
        };
        let mut machine_ids = BTreeSet::new();
        let mut agent_ids = BTreeSet::new();
        let mut list_readers = BTreeSet::new();
        for record in records {
            // An answer's reply shows the settled card, which takes no list.
            if method != "consent.answer" {
                if let Some(readers) = signature_list::readers(&record, reader.option_grants) {
                    if stamp.card_visible(&record, params) {
                        list_readers.extend(readers);
                    }
                }
            }
            if let Some(grant) = &record.request.grant {
                if reader.grant_cards
                    && (!grant.alternatives() || reader.alternatives)
                    && (!grant.batch() || reader.batch)
                {
                    // The list leaves such a card out; its projection fails too.
                    let Ok(payloads) = grant.payloads() else {
                        continue;
                    };
                    if (reader.groups
                        || !payloads.iter().any(GrantPayload::requires_groups_feature))
                        && (reader.secrets
                            || !payloads.iter().any(GrantPayload::requires_secrets_feature))
                    {
                        for payload in &payloads {
                            payload_machine_ids(payload, &mut machine_ids);
                            payload_agent_ids(payload, &mut agent_ids);
                        }
                    }
                }
            }
            if reader.flow_install_grants {
                for grant in flow_grants(&record) {
                    if let Ok(payload) = grant.body.payload() {
                        payload_machine_ids(&payload, &mut machine_ids);
                    }
                }
            }
            if reader.option_grants {
                for grant in record.request.option_grants().unwrap_or_default() {
                    if let Ok(payload) = grant.body.payload() {
                        payload_machine_ids(&payload, &mut machine_ids);
                        payload_agent_ids(&payload, &mut agent_ids);
                    }
                }
            }
        }
        let (computers, agents, list_modules) = tokio::join!(
            self.grant_computers_until(machine_ids, deadline),
            self.grant_agents_until(agent_ids, deadline),
            self.signature_list_modules(list_readers, deadline),
        );
        let names = Names {
            agents,
            ..computers.0
        };
        Ok((names, list_modules))
    }

    pub(super) async fn lookup_grant_agents(
        &self,
        agent_ids: BTreeSet<String>,
    ) -> BTreeMap<String, Name> {
        self.grant_agents_until(agent_ids, crate::name_deadline())
            .await
    }

    async fn grant_agents_until(
        &self,
        agent_ids: BTreeSet<String>,
        deadline: Instant,
    ) -> BTreeMap<String, Name> {
        let names = self.agent_names(agent_ids, deadline).await.into_iter();
        names
            .filter(|(_, name)| fit_to_show(name))
            .map(|(id, name)| {
                let source = "directory".into();
                (id, Name { name, source })
            })
            .collect()
    }

    /// An automation install's grant rows must be held on this computer, as
    /// Connected Devices names it. When Connected Devices can't say, the
    /// filing is refused as unavailable so the requester retries it.
    pub(super) async fn check_flow_grant_computer(
        &self,
        body: &FlowInstallSecrets,
    ) -> Result<(), Refusal> {
        if body.grants.is_empty() {
            return Ok(());
        }
        let machine_ids = body
            .grants
            .iter()
            .map(|grant| grant.machine_id.clone())
            .collect();
        let local = self
            .lookup_grant_computers(machine_ids)
            .await
            .1
            .ok_or_else(|| {
                Refusal::new(
                    "consent_unavailable",
                    "Connected Devices did not report this computer's machine id; retry the filing",
                )
            })?;
        match body.grants.iter().find(|grant| grant.machine_id != local) {
            Some(grant) => Err(crate::invalid(format!(
                "flow_install.secrets[{}].grant.payload_b64url.rows[0].holder.machine_id: must be this computer's Connected Devices machine id",
                grant.index
            ))),
            None => Ok(()),
        }
    }

    pub(super) async fn lookup_grant_computers(
        &self,
        machine_ids: BTreeSet<String>,
    ) -> (Names, Option<String>) {
        self.grant_computers_until(machine_ids, crate::name_deadline())
            .await
    }

    async fn grant_computers_until(
        &self,
        machine_ids: BTreeSet<String>,
        deadline: Instant,
    ) -> (Names, Option<String>) {
        if machine_ids.is_empty() {
            return (Names::default(), None);
        }
        let mut names = Names::default();
        let mut local = None;
        if let Some(reply) = self
            .read_connected_computers_until(json!({"machine_ids":machine_ids}), deadline)
            .await
        {
            local = Some(reply.local.machine_id.clone());
            for computer in std::iter::once(reply.local).chain(reply.computers) {
                if machine_ids.contains(&computer.machine_id) {
                    if let Some(name) = computer.name {
                        names.computers.entry(computer.machine_id).or_insert(Name {
                            name,
                            source: "paired".into(),
                        });
                    }
                }
            }
        }
        (names, local)
    }

    pub(super) async fn read_connected_computers(&self, params: Value) -> Option<ComputersRead> {
        self.read_connected_computers_until(params, crate::name_deadline())
            .await
    }

    pub(super) async fn read_connected_computers_until(
        &self,
        params: Value,
        deadline: Instant,
    ) -> Option<ComputersRead> {
        let runtime = self.permissions_runtime();
        let reply = tokio::time::timeout_at(
            deadline,
            runtime.call("callosum", "callosum.computers_read", params),
        )
        .await
        .ok()?
        .ok()?;
        let mut read: ComputersRead = serde_json::from_value(reply).ok()?;
        for computer in std::iter::once(&mut read.local).chain(&mut read.computers) {
            computer.name = computer.name.as_deref().and_then(computer_name);
        }
        Some(read)
    }
}

/// Add the names that the guard filed for a permission's subjects.
pub(super) fn with_subject_names(names: &Names, filed: Option<&BTreeMap<String, String>>) -> Names {
    let mut names = names.clone();
    for (id, name) in filed.into_iter().flatten() {
        if fit_to_show(name) {
            names.subjects.insert(
                id.clone(),
                Name {
                    name: name.clone(),
                    source: "guard".into(),
                },
            );
        }
    }
    names
}

/// "For an hour" ends an hour after the permission was prepared, not after the yes. So
/// it leaves the card after ten minutes, while the other choices stay. An answer from a
/// screen that still shows it counts until the hour is over.
fn leave_out_short_hour(value: &mut Value, cards: &[(GrantPayload, GrantCard)], now_ms: i64) {
    const LEAST_LEFT_MS: i64 = 50 * 60_000;
    let short: Vec<bool> = cards
        .iter()
        .map(|(payload, _)| {
            (payload.expires_at_ms()).is_some_and(|at| at.saturating_sub(now_ms) < LEAST_LEFT_MS)
        })
        .collect();
    // Apps can't read a card without any alternative.
    if short.iter().all(|short| *short) {
        return;
    }
    let mut kept = short.iter().map(|short| !short);
    let alternatives = value["grant"]["alternatives"].as_array_mut();
    alternatives
        .expect("served alternatives")
        .retain(|_| kept.next().unwrap_or(true));
    let gone = |option: &Value| {
        let of_option =
            |(payload, _): &(GrantPayload, GrantCard)| option["grant_id"] == payload.grant_id();
        cards
            .iter()
            .position(of_option)
            .is_some_and(|index| short[index])
    };
    let options = value["options"].as_array_mut().expect("served options");
    options.retain(|option| !gone(option));
}

pub(super) fn project(
    mut value: Value,
    record: &ElicitationRecord,
    names: &Names,
    shown: Shown,
) -> Result<Value, Refusal> {
    if shown.option_grants {
        option_grants::project(&mut value, record, names)?;
    }
    if let Some(grant) = &record.request.grant {
        let names = with_subject_names(names, grant.subject_names());
        let cards = grant
            .payloads()?
            .into_iter()
            .map(|payload| {
                let card = render(&payload, &names);
                (payload, card)
            })
            .collect::<Vec<_>>();
        let alternatives = matches!(grant, GrantRequest::Alternatives(_));
        value["prompt"] = json!(grant_prompt::line(&cards, alternatives, hidden));
        for (index, (_, card)) in cards.iter().enumerate() {
            let card = json!(card);
            match grant {
                GrantRequest::Single(_) => value["grant"]["card"] = card,
                GrantRequest::Alternatives(_) => {
                    value["grant"]["alternatives"][index]["card"] = card
                }
                GrantRequest::Batch(_) => value["grant"]["records"][index]["card"] = card,
            }
        }
        if alternatives && record.state == State::Pending {
            leave_out_short_hour(&mut value, &cards, shown.now_ms);
        }
    }
    // Served rows are a convenience; the reader renders the payload itself.
    for grant in flow_grants(record) {
        let card = render(&grant.body.payload()?, names);
        let served = &mut value["flowInstall"]["secrets"][grant.index]["grant"];
        served["rows"] = json!(card.rows);
        if let Some(at) = card.expires_at_ms {
            served["expires_at_ms"] = json!(at);
        }
        if !card.replaces.is_empty() {
            served["replaces"] = json!(card.replaces);
        }
    }
    Ok(value)
}

/// Refuse `grantListSignature` on every card and choice that has no use for it,
/// so that no kind of card ignores the member.
pub(super) fn check_list_member(
    record: &ElicitationRecord,
    choice: &str,
    params: &Value,
) -> Result<(), Refusal> {
    match &record.request.grant {
        Some(grant) => grant.signed_things(choice)?.check_list_member(params),
        // Their answers are checked with their picks, see `option_grants`.
        None if record.request.has_option_grants() => Ok(()),
        None => match flow_secrets(record).filter(|_| approves(record, choice)) {
            Some(body) => body.signed_things().check_list_member(params),
            None => SignedThings::default().check_list_member(params),
        },
    }
}

/// The modules that check a signed list on one of this card's choices, or
/// `None` if no choice takes one.
pub(super) fn list_guards(
    record: &ElicitationRecord,
    option_grants: bool,
) -> Option<BTreeSet<String>> {
    if record.request.has_option_grants() {
        return option_grants
            .then(|| option_grants::list_guards(&record.request))
            .flatten();
    }
    let install = flow_secrets(record);
    record.request.options.iter().find_map(|option| {
        let signed = match (&record.request.grant, &install) {
            (Some(grant), _) => grant.signed_things(&option.id).ok()?,
            (None, Some(body)) if option.effect == "grant" => body.signed_things(),
            _ => return None,
        };
        signed.list_guards().ok()?
    })
}

fn approves(record: &ElicitationRecord, choice: &str) -> bool {
    record
        .request
        .options
        .iter()
        .any(|option| option.id == choice && option.effect == "grant")
}

/// Check the signatures in an automation install's answer: an approval of one
/// signed thing takes one `grantSignatures` entry, an approval of two or more things
/// takes `grantListSignature`, and a decline, and any card without grant
/// entries, signs none. Returns the signatures for the entries' containers.
pub(super) fn check_flow_answer(
    record: &ElicitationRecord,
    choice: &str,
    params: &Value,
) -> Result<Option<CardSignatures>, Refusal> {
    let unsigned = |message: &str| match params.get("grantSignatures") {
        Some(_) => Err(Refusal::new("elicitation_invalid_answer", message)),
        None => Ok(None),
    };
    let Some(body) = flow_secrets(record).filter(|body| !body.grants.is_empty()) else {
        return unsigned("grantSignatures requires an automation install with grant entries");
    };
    if !approves(record, choice) {
        return unsigned("decline must not carry grantSignatures");
    }
    CardSignatures::parse(params, &body.signed_things()).map(Some)
}

pub(super) enum ExtendedAnswer<'a> {
    ChoiceOnly,
    Local(&'a Value),
    Signatures(CardSignatures),
}

pub(super) fn check_extended_answer<'a>(
    grant: &GrantRequest,
    choice: &str,
    params: &'a Value,
    trusted_desktop: bool,
) -> Result<ExtendedAnswer<'a>, Refusal> {
    let invalid = |message| Refusal::new("elicitation_invalid_answer", message);
    let signed = grant.signed_things(choice)?;
    let local = matches!(grant, GrantRequest::Alternatives(alternatives) if alternatives.local_choices.iter().any(|id| id == choice));
    let allowed: &[&str] = if !signed.records.is_empty() {
        &["grantSignatures", "grantListSignature"]
    } else if local && !trusted_desktop {
        &["secretUseAnswer", "envelope_b64url", "signature_b64url"]
    } else {
        &[]
    };
    if params.as_object().is_some_and(|fields| {
        fields
            .keys()
            .any(|key| !crate::answers_every_card(key) && !allowed.contains(&key.as_str()))
    }) {
        return Err(invalid(
            "answer carries members not permitted for this grant choice",
        ));
    }
    if !signed.records.is_empty() {
        return CardSignatures::parse(params, &signed).map(ExtendedAnswer::Signatures);
    }
    if local && !trusted_desktop {
        return Ok(ExtendedAnswer::Local(params));
    }
    Ok(ExtendedAnswer::ChoiceOnly)
}

pub(super) fn check_answer(
    choice: &str,
    params: &Value,
) -> Result<Option<GrantSignature>, Refusal> {
    let invalid = |message| Refusal::new("elicitation_invalid_answer", message);
    let approve = choice == "approve";
    if !approve && params.get("grantSignature").is_some() {
        return Err(invalid("decline must not carry grantSignature"));
    }
    if params.as_object().is_some_and(|fields| {
        fields
            .keys()
            .any(|key| !(crate::answers_every_card(key) || (approve && key == "grantSignature")))
    }) {
        return Err(invalid(if approve {
            "grant approval takes only an id, a choice, clientFeatures and grantSignature"
        } else {
            "grant decline takes only an id, a choice and clientFeatures"
        }));
    }
    approve
        .then(|| GrantSignature::parse(params.get("grantSignature")))
        .transpose()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use async_trait::async_trait;
    use cingulate_grant::{
        Action, Decision, Effect, GrantInput, GrantPayload, Holder, RowInput, Subject, SubjectKind,
    };

    use super::*;
    use crate::{Options, PermissionsCallError, PermissionsCatalog, PermissionsRuntime};

    struct ComputersReply {
        ids: Vec<String>,
        reply: Value,
    }

    #[async_trait]
    impl PermissionsRuntime for ComputersReply {
        async fn catalog(&self) -> Result<PermissionsCatalog, String> {
            panic!("grant name lookup should not query the catalog")
        }

        async fn call(
            &self,
            module: &str,
            method: &str,
            params: Value,
        ) -> Result<Value, PermissionsCallError> {
            assert_eq!(module, "callosum");
            assert_eq!(method, "callosum.computers_read");
            assert_eq!(params, json!({"machine_ids":self.ids}));
            Ok(self.reply.clone())
        }
    }

    fn payload(computers: Vec<String>) -> GrantPayload {
        GrantPayload::encode(
            GrantInput {
                grant_id: "abcdef01000000000000000000000000".into(),
                issuer: "plexus".into(),
                decision: Decision::Use,
                rows: vec![RowInput {
                    holder: Holder::Agent {
                        agent_id: "example".into(),
                        workers: None,
                    },
                    subject: Subject {
                        kind: SubjectKind::Connection,
                        destination: None,
                        id: "connection:notes".into(),
                    },
                    resource: None,
                    actions: vec![Action {
                        id: "notes.list".into(),
                        definition_digest: "34".repeat(32),
                        label: "List notes".into(),
                        effect: Effect::Read,
                    }],
                    groups: vec![],
                    methods: None,
                }],
                computers,
                expires_at_ms: None,
                replaces: vec![],
            },
            1_800_000_000_000,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn a_computer_keeps_its_name_without_the_characters_that_apps_refuse() {
        let handler = Handler::new(Options::default());
        let id = "1".repeat(32);
        for (name, expected) in [
            ("👩\u{200d}💻 Studio", Some("👩💻 Studio".to_owned())),
            ("Home\u{202e}\n Desk", Some("Home Desk".to_owned())),
            (&"ö".repeat(64), Some("ö".repeat(64))),
            (&"ö".repeat(65), Some(format!("{}…", "ö".repeat(63)))),
            ("\u{200b} \u{feff}", None),
        ] {
            let computer = json!({"machine_id":id,"fingerprint":id,"name":name});
            handler.set_permissions_runtime(Arc::new(ComputersReply {
                ids: vec![id.clone()],
                reply: json!({"self":computer,"computers":[]}),
            }));
            let (names, local) = handler.lookup_grant_computers([id.clone()].into()).await;
            assert_eq!(
                names.computers.get(&id).map(|name| &name.name),
                expected.as_ref()
            );
            assert_eq!(
                local.as_ref(),
                Some(&id),
                "the computer itself is still known"
            );
        }
    }

    #[tokio::test]
    async fn grant_names_render_from_tagged_computers_read_replies() {
        let fixtures: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/computers-read-v1/cases.json"
        ))
        .unwrap();
        let all: &[(&str, &str, &str)] = &[
            ("1", "Home Desk", "paired"),
            ("2", "Work Desk", "paired"),
            ("3", "Unknown computer ‹33333333›", "unknown"),
        ];
        let filtered: &[(&str, &str, &str)] = &[
            ("1", "Home Desk", "paired"),
            ("2", "Work Desk", "paired"),
            ("4", "Unknown computer ‹44444444›", "unknown"),
            ("5", "Unknown computer ‹55555555›", "unknown"),
        ];
        let handler = Handler::new(Options::default());
        for (case, expected) in [("all", all), ("filtered", filtered)] {
            let fixture = fixtures["cases"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["name"] == case)
                .unwrap();
            let ids: Vec<_> = expected
                .iter()
                .map(|(digit, _, _)| digit.repeat(32))
                .collect();
            handler.set_permissions_runtime(Arc::new(ComputersReply {
                ids: ids.clone(),
                reply: fixture["reply"].clone(),
            }));
            let names = handler
                .lookup_grant_computers(ids.iter().cloned().collect())
                .await;
            let card = render(&payload(ids), &names.0);
            assert_eq!(card.computers.len(), expected.len(), "{case}");
            for (computer, (digit, name, source)) in card.computers.iter().zip(expected) {
                assert_eq!(computer.machine_id, digit.repeat(32), "{case}");
                assert_eq!(computer.name, *name, "{case}");
                assert_eq!(computer.name_source, *source, "{case}");
            }
        }
    }
}
