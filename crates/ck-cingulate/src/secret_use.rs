use std::collections::BTreeSet;

use cingulate_decode::{Refusal, SecretUse};
use cingulate_grant::{render_computers, Names};
use cingulate_store::{ElicitationRecord, RequestIdentity, Subject};
use serde_json::{json, Value};

use crate::{feature_declared, requester_name, Handler, Stamp};

pub const FEATURE: &str = "secret-use-envelope";

/// The issuing vault's route. In fleet mode it files every agent secret card
/// with its own computer's Approvals.
pub(super) const VAULT: &str = "reserved:claustrum";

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
        let agent_id = first.agent_id.clone().filter(|id| !id.trim().is_empty());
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
        let via_worker = agent_id.is_some() && first.scope.kind == "worker";
        let worker_title = if via_worker {
            self.worker_title(&first.scope.r#ref).await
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
        })
    }

    /// Resolve fleet issuing-vault names with the same Connected Devices lookup
    /// used by grant cards, outside the store lock.
    pub(super) async fn secret_use_names(
        &self,
        stamp: &Stamp,
        method: &str,
        operator_surface: bool,
        id: Option<&str>,
        params: &Value,
    ) -> Result<Names, Refusal> {
        if !stamp.is_vault_statement_approver() || !feature_declared(params, FEATURE) {
            return Ok(Names::default());
        }
        let now = self.inner.options.clock.now_ms();
        let records = match method {
            "consent.list_pending" => {
                self.with_store(|store| store.pending_secret_use_envelope(now))
                    .await?
            }
            "consent.answer" | "consent.get" if operator_surface => self
                .with_store(|store| store.get_phone(id.expect("operator card id"), now))
                .await?
                .into_iter()
                .collect(),
            _ => return Ok(Names::default()),
        };
        let mut machine_ids = BTreeSet::new();
        for record in records {
            if let Some(body) = &record.request.secret_use {
                machine_ids.extend(body.fleet_machine_id()?);
            }
        }
        Ok(self.lookup_grant_computers(machine_ids).await.0)
    }
}

/// Add the issuing computer only to fleet statements. Older statement versions
/// keep their existing served shape byte for byte.
pub(super) fn project(mut value: Value, record: &ElicitationRecord, names: &Names) -> Value {
    let Some(machine_id) = record
        .request
        .secret_use
        .as_ref()
        .and_then(|body| body.fleet_machine_id().ok().flatten())
    else {
        return value;
    };
    if let Some(computer) = render_computers(&[machine_id], names).pop() {
        value["secretUse"]["computer"] = json!(computer);
    }
    value
}
