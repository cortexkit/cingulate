use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use cingulate_decode::{FlowGrant, FlowInstallSecrets, GrantRequest, GrantSignature, Refusal};
use cingulate_grant::{render, GrantPayload, Holder, Name, Names};
use cingulate_store::ElicitationRecord;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{grant_prompt, permissions_deny_check::hidden, Handler};

const NAME_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Deserialize)]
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
pub(super) struct NameReader {
    pub grant_cards: bool,
    pub groups: bool,
    pub secrets: bool,
    pub alternatives: bool,
    pub batch: bool,
    pub flow_install_grants: bool,
}

/// Every computer a payload names: its listed computers, an automation
/// holder's computer and a secret destination's computer.
fn payload_machine_ids(payload: &GrantPayload, machine_ids: &mut BTreeSet<String>) {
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
fn payload_agent_ids(payload: &GrantPayload, agent_ids: &mut BTreeSet<String>) {
    for row in payload.rows() {
        if let Holder::Agent { agent_id, .. } = row.holder() {
            agent_ids.insert(agent_id.clone());
        }
    }
}

/// Apps refuse a card whose names are empty or hold hidden characters, so such
/// a name counts as missing and the card shows the id.
fn fit_to_show(name: &str) -> bool {
    !name.trim().is_empty() && name.chars().count() <= 64 && !name.chars().any(hidden)
}

/// The grant entries of an automation install card; empty for other cards.
fn flow_grants(record: &ElicitationRecord) -> Vec<FlowGrant> {
    record
        .request
        .retained_flow_install_secrets()
        .ok()
        .flatten()
        .map(|body| body.grants)
        .unwrap_or_default()
}

impl Handler {
    /// Resolve grant display names outside the store lock. Computers come from
    /// Callosum and Fonsos from Agents and Projects; project and subject
    /// authorities can be added here when available. A missing name never
    /// changes what a card would grant.
    pub(super) async fn grant_card_names(
        &self,
        method: &str,
        operator_surface: bool,
        id: Option<&str>,
        reader: NameReader,
    ) -> Result<Names, Refusal> {
        let now = self.inner.options.clock.now_ms();
        let records = match method {
            "consent.list_pending" => self.with_store(|store| store.pending_grants(now)).await?,
            "consent.answer" | "consent.get" if operator_surface => self
                .with_store(|store| store.get_phone(id.expect("operator card id"), now))
                .await?
                .into_iter()
                .collect(),
            _ => return Ok(Names::default()),
        };
        let mut machine_ids = BTreeSet::new();
        let mut agent_ids = BTreeSet::new();
        for record in records {
            if let Some(grant) = &record.request.grant {
                if reader.grant_cards
                    && (!grant.alternatives() || reader.alternatives)
                    && (!grant.batch() || reader.batch)
                {
                    let payloads = grant.payloads()?;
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
                    payload_machine_ids(&grant.body.payload()?, &mut machine_ids);
                }
            }
        }
        let (computers, agents) = tokio::join!(
            self.lookup_grant_computers(machine_ids),
            self.lookup_grant_agents(agent_ids),
        );
        Ok(Names {
            agents,
            ..computers.0
        })
    }

    /// Names found before the limit are kept; the rest show their id.
    async fn lookup_grant_agents(&self, agent_ids: BTreeSet<String>) -> BTreeMap<String, Name> {
        let mut names = BTreeMap::new();
        let deadline = tokio::time::Instant::now() + NAME_TIMEOUT;
        for id in agent_ids {
            // The first lookup reads the whole roster, so the others are quick.
            let Ok(name) = tokio::time::timeout_at(deadline, self.access_agent_name(&id)).await
            else {
                break;
            };
            if let Some(name) = name.filter(|name| fit_to_show(name)) {
                names.insert(
                    id,
                    Name {
                        name,
                        source: "directory".into(),
                    },
                );
            }
        }
        names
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
        if machine_ids.is_empty() {
            return (Names::default(), None);
        }
        let mut names = Names::default();
        let mut local = None;
        if let Some(reply) = self
            .read_connected_computers(json!({"machine_ids":machine_ids}))
            .await
        {
            local = Some(reply.local.machine_id.clone());
            for computer in std::iter::once(reply.local).chain(reply.computers) {
                if machine_ids.contains(&computer.machine_id) {
                    if let Some(name) = computer.name.filter(|name| !name.trim().is_empty()) {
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
        let runtime = self.permissions_runtime();
        tokio::time::timeout(
            NAME_TIMEOUT,
            runtime.call("callosum", "callosum.computers_read", params),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .and_then(|value| serde_json::from_value(value).ok())
    }
}

pub(super) fn project(
    mut value: Value,
    record: &ElicitationRecord,
    names: &Names,
) -> Result<Value, Refusal> {
    if let Some(grant) = &record.request.grant {
        let mut names = names.clone();
        for (id, name) in grant.subject_names().into_iter().flatten() {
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
        let cards = grant
            .payloads()?
            .into_iter()
            .map(|payload| {
                let card = render(&payload, &names);
                (payload, card)
            })
            .collect::<Vec<_>>();
        let alternatives = matches!(grant, GrantRequest::Alternatives(_));
        value["prompt"] = json!(grant_prompt::line(&cards, alternatives));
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
    }
    // Served rows are a convenience; the reader renders the payload itself.
    for grant in flow_grants(record) {
        value["flowInstall"]["secrets"][grant.index]["grant"]["rows"] =
            json!(render(&grant.body.payload()?, names).rows);
    }
    Ok(value)
}

/// Check an automation install answer's `grantSignatures`: an approval
/// carries exactly one well-formed signature for every grant entry, keyed by
/// grant id; a decline, and any card without grant entries, carries none.
/// Returns the signatures to sign each entry's container with.
pub(super) fn check_flow_answer(
    record: &ElicitationRecord,
    choice: &str,
    params: &Value,
) -> Result<Option<Vec<(String, GrantSignature)>>, Refusal> {
    let invalid = |message: String| Refusal::new("elicitation_invalid_answer", message);
    let grants = flow_grants(record);
    let supplied = params.get("grantSignatures");
    if grants.is_empty() {
        return match supplied {
            Some(_) => Err(invalid(
                "grantSignatures requires an automation install with grant entries".into(),
            )),
            None => Ok(None),
        };
    }
    let approves = record
        .request
        .options
        .iter()
        .any(|option| option.id == choice && option.effect == "grant");
    if !approves {
        return match supplied {
            Some(_) => Err(invalid("decline must not carry grantSignatures".into())),
            None => Ok(None),
        };
    }
    let ids = grants
        .iter()
        .map(|grant| grant.grant_id.as_str())
        .collect::<Vec<_>>();
    parse_signatures(&ids, supplied).map(Some)
}

fn parse_signatures(
    ids: &[&str],
    supplied: Option<&Value>,
) -> Result<Vec<(String, GrantSignature)>, Refusal> {
    let invalid = |message: String| Refusal::new("elicitation_invalid_answer", message);
    let supplied = supplied.and_then(Value::as_array).ok_or_else(|| {
        invalid(
            "approve requires grantSignatures: [{grant_id, signer, signature_b64url}], one for every grant entry"
                .into(),
        )
    })?;
    let mut signatures: Vec<(String, GrantSignature)> = Vec::new();
    for (index, item) in supplied.iter().enumerate() {
        let fields = item
            .as_object()
            .ok_or_else(|| invalid(format!("grantSignatures[{index}] must be an object")))?;
        if fields
            .keys()
            .any(|key| !matches!(key.as_str(), "grant_id" | "signer" | "signature_b64url"))
        {
            return Err(invalid(format!(
                "grantSignatures[{index}] contains an unknown member"
            )));
        }
        let grant_id = fields
            .get("grant_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                invalid(format!(
                    "grantSignatures[{index}].grant_id must be a string"
                ))
            })?;
        if !ids.contains(&grant_id) {
            return Err(invalid(format!(
                "grantSignatures[{index}].grant_id names no grant entry on this card"
            )));
        }
        if signatures.iter().any(|(id, _)| id == grant_id) {
            return Err(invalid(format!(
                "grantSignatures[{index}].grant_id repeats an earlier signature"
            )));
        }
        let signature =
            GrantSignature::parse_fields(fields.get("signer"), fields.get("signature_b64url"))
                .map_err(|detail| invalid(format!("grantSignatures[{index}].{detail}")))?;
        signatures.push((grant_id.to_owned(), signature));
    }
    if signatures.len() != ids.len() {
        return Err(invalid(
            "grantSignatures must hold exactly one signature for every grant entry".into(),
        ));
    }
    Ok(signatures)
}

pub(super) enum ExtendedAnswer<'a> {
    ChoiceOnly,
    Local(&'a Value),
    Signatures(Vec<(String, GrantSignature)>),
}

pub(super) fn check_extended_answer<'a>(
    grant: &GrantRequest,
    choice: &str,
    params: &'a Value,
    trusted_desktop: bool,
) -> Result<ExtendedAnswer<'a>, Refusal> {
    let invalid = |message| Refusal::new("elicitation_invalid_answer", message);
    let entries = grant.backed_entries(choice)?;
    let local = matches!(grant, GrantRequest::Alternatives(alternatives) if alternatives.local_choices.iter().any(|id| id == choice));
    let allowed: &[&str] = if !entries.is_empty() {
        &["grantSignatures"]
    } else if local && !trusted_desktop {
        &["secretUseAnswer", "envelope_b64url", "signature_b64url"]
    } else {
        &[]
    };
    if params.as_object().is_some_and(|fields| {
        fields.keys().any(|key| {
            !matches!(
                key.as_str(),
                "elicitationId" | "choiceId" | "clientFeatures"
            ) && !allowed.contains(&key.as_str())
        })
    }) {
        return Err(invalid(
            "answer carries members not permitted for this grant choice",
        ));
    }
    if !entries.is_empty() {
        let ids = entries
            .iter()
            .map(|(id, _)| id.as_str())
            .collect::<Vec<_>>();
        return parse_signatures(&ids, params.get("grantSignatures"))
            .map(ExtendedAnswer::Signatures);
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
        fields.keys().any(|key| {
            !(matches!(
                key.as_str(),
                "elicitationId" | "choiceId" | "clientFeatures"
            ) || (approve && key == "grantSignature"))
        })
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
