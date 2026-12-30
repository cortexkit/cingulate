use std::collections::{BTreeMap, BTreeSet};

use cingulate_decode::{Refusal, SecretUse};
use cingulate_store::{ElicitationRecord, RequestIdentity, Subject};
use serde::Serialize;
use serde_json::{json, Value};

use crate::{feature_declared, grant_card::Computer, requester_name, Handler, Stamp};

pub use cingulate_decode::card_features::SECRET_USE_ENVELOPE as FEATURE;

/// The issuing vault's route. In fleet mode it files every agent secret card
/// with its own computer's Approvals.
pub(super) const VAULT: &str = "reserved:claustrum";

pub(super) type MemberComputers = BTreeMap<String, IssuingComputer>;

/// The computers named on vault cards, by fleet member. The two kinds stay apart
/// because their readers differ, and each name is part of the list revision that
/// its readers get.
#[derive(Default)]
pub(super) struct VaultComputers {
    pub(super) secret_use: MemberComputers,
    pub(super) recovery_passkey: MemberComputers,
    /// The name of the computer where the answered card's program runs.
    pub(super) program_input: Option<String>,
}

#[derive(Serialize)]
pub(super) struct IssuingComputer {
    member_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    machine_id: Option<String>,
    short_id: String,
    name: String,
    name_source: &'static str,
    clash: bool,
}

impl IssuingComputer {
    fn new(member_id: String, matched: Option<Computer>) -> Self {
        let fingerprint = member_id
            .strip_prefix("fed-computer:")
            .expect("validated fleet member");
        // All statements on a card have the same member, so eight characters
        // are enough to distinguish it and no name on the card can clash.
        let short_id = fingerprint[..8].to_owned();
        let (machine_id, name) = matched.map_or((None, None), |computer| {
            (Some(computer.machine_id), computer.name)
        });
        let (name, name_source) = name.map_or_else(
            || (format!("Unknown computer ‹{short_id}›"), "unknown"),
            |name| (name, "paired"),
        );
        Self {
            member_id,
            machine_id,
            short_id,
            name,
            name_source,
            clash: false,
        }
    }
}

impl Handler {
    /// The requester and owner of a vault-filed `secret_use` card come from the
    /// vault's route stamp. The vault's route carries no agent scope, so the card
    /// names the agent its statements were issued for: the statement's agent,
    /// resolved to a display name, and the worker title when a worker asked.
    /// Only fleet statements may be filed this way; forwarded-mode cards still
    /// come from AFT or Cerebellum.
    pub(super) async fn vault_secret_use_identity(
        &self,
        stamp: &Stamp,
        body: &SecretUse,
    ) -> Result<RequestIdentity, Refusal> {
        let statements = body.statements()?;
        if let Some(index) = statements.iter().position(|s| !s.is_fleet()) {
            return Err(Refusal::new(
                "elicitation_requester_refused",
                format!(
                    "secret_use.items[{index}].statement_b64url: requester {VAULT} may file \
                     only fleet statements"
                ),
            ));
        }
        // Every statement on a card names the same agent; the filing checks enforce it.
        let first = &statements[0];
        let agent_id = first
            .agent_id()
            .filter(|id| !id.trim().is_empty())
            .map(str::to_owned);
        let mut resolved_name = None;
        if let Some(agent_id) = &agent_id {
            if let Some(agent) = self
                .inner
                .options
                .resolver
                .resolve(agent_id)
                .await
                .ok()
                .flatten()
            {
                if agent.retired {
                    return Err(Refusal::new("consent_retired", "subject agent is retired"));
                }
                resolved_name = agent.name;
            }
        }
        let via_worker = agent_id.is_some() && first.scope().kind == "worker";
        let worker_title = if via_worker {
            self.worker_title(&first.scope().reference).await
        } else {
            None
        };
        let label = resolved_name
            .clone()
            .or_else(|| agent_id.clone())
            .unwrap_or_else(|| requester_name(stamp.label()).unwrap_or(VAULT).to_owned());
        Ok(RequestIdentity {
            owner: stamp.owner(),
            requester: stamp.label().into(),
            subject: Subject {
                federated: None,
                head_agent_id: agent_id.clone().unwrap_or_default(),
                agent_id,
                label,
                via_worker,
                worker_title,
            },
            resolved_name,
            // The vault's route has no agent scope to attribute or to end with a session.
            asker: None,
            head: None,
            quick_session: stamp.quick_session(),
            project_id: None,
        })
    }

    /// Resolve the computers of fleet statements and recovery passkey cards by
    /// their Connected Devices fingerprints, outside the store lock. The provider
    /// only supports filtering by machine ID.
    pub(super) async fn secret_use_names(
        &self,
        stamp: &Stamp,
        method: &str,
        deadline: tokio::time::Instant,
        id: Option<&str>,
        params: &Value,
    ) -> Result<VaultComputers, Refusal> {
        let statements = stamp.is_vault_statement_approver() && feature_declared(params, FEATURE);
        let passkeys = stamp.vault_recovery_passkey_visible(params);
        if !statements && !passkeys {
            return Ok(VaultComputers::default());
        }
        let now = self.inner.options.clock.now_ms();
        let records = match method {
            "consent.list_pending" => {
                self.with_store(|store| {
                    let mut records = Vec::new();
                    if statements {
                        records.extend(store.pending_secret_use_envelope(now)?);
                    }
                    if passkeys {
                        records.extend(store.pending_vault_recovery_passkey(now)?);
                    }
                    Ok(records)
                })
                .await?
            }
            "consent.answer" | "consent.get" if stamp.operator_surface => self
                .with_store(|store| store.get_phone(id.expect("operator card id"), now))
                .await?
                .into_iter()
                .collect(),
            _ => return Ok(VaultComputers::default()),
        };
        let mut members = BTreeSet::new();
        let mut passkey_members = BTreeSet::new();
        let mut program_member = None;
        for record in records {
            if let Some(body) = record.request.secret_use.as_ref().filter(|_| statements) {
                // A card that a newer version stored may not be readable after the
                // way back. It has no name then, and the others keep theirs.
                members.extend(body.fleet_member_id().ok().flatten());
                if method == "consent.answer" {
                    program_member = body.program_input_computer().ok().flatten();
                }
            }
            if let Some(body) = &record.request.vault_recovery_passkey {
                passkey_members.extend(body.member_id().ok());
            }
        }
        let mut names = VaultComputers::default();
        if members.is_empty() && passkey_members.is_empty() && program_member.is_none() {
            return Ok(names);
        }
        if let Some(reply) = self
            .read_connected_computers_until(json!({}), deadline)
            .await
        {
            for computer in std::iter::once(reply.local).chain(reply.computers) {
                let member_id = format!("fed-computer:{}", computer.fingerprint);
                if program_member.as_deref() == Some(member_id.as_str()) {
                    names.program_input = computer.name.clone();
                }
                if passkey_members.remove(&member_id) {
                    names.recovery_passkey.insert(
                        member_id.clone(),
                        IssuingComputer::new(member_id.clone(), Some(computer.clone())),
                    );
                }
                if members.remove(&member_id) {
                    names.secret_use.insert(
                        member_id.clone(),
                        IssuingComputer::new(member_id, Some(computer)),
                    );
                }
            }
        }
        Ok(names)
    }
}

/// Add the issuing computer to fleet statements, and to the sentence of a recovery
/// passkey card. Older statement versions keep their existing served shape byte
/// for byte.
pub(super) fn project(
    mut value: Value,
    record: &ElicitationRecord,
    names: &VaultComputers,
) -> Value {
    if let Some(body) = &record.request.vault_recovery_passkey {
        let name = body.member_id().ok().and_then(|member| {
            let computer = names.recovery_passkey.get(&member)?;
            (computer.name_source == "paired").then_some(computer.name.as_str())
        });
        if let Ok(prompt) = body.prompt(name) {
            value["prompt"] = json!(prompt);
        }
        return value;
    }
    let Some(member_id) = record
        .request
        .secret_use
        .as_ref()
        .and_then(|body| body.fleet_member_id().ok().flatten())
    else {
        return value;
    };
    value["secretUse"]["computer"] = match names.secret_use.get(&member_id) {
        Some(computer) => json!(computer),
        None => json!(IssuingComputer::new(member_id, None)),
    };
    value
}
