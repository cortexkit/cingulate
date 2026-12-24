//! Who a card says is asking, and for whom it was filed.
//!
//! The daemon's word on the route decides. What a filing says about itself counts
//! only where a comment below says so.

use cingulate_decode::{ConsentRequest, Refusal};
use cingulate_store::{
    is_prefrontal_module, is_prefrontal_principal, requester_name, RequestIdentity, ScopeIdentity,
    Subject, OPERATOR_DECISION,
};
use subc_protocol::Principal;

use crate::{
    federated, invalid, requester_admission, secret_use::VAULT, Handler, Stamp, SubjectAgent,
};

impl Handler {
    pub(super) async fn identity(
        &self,
        stamp: &Stamp,
        request: &ConsentRequest,
    ) -> Result<RequestIdentity, Refusal> {
        if !stamp
            .allowed_kind()
            .is_some_and(|kinds| kinds.contains(&request.kind.as_str()))
        {
            return Err(stamp.refuse());
        }
        if let Some(facts) = federated::facts(stamp)? {
            if request.kind != "consent"
                || requester_admission(stamp.label())
                    .is_none_or(|admission| admission.agent != SubjectAgent::Carried)
            {
                return Err(stamp.refuse());
            }
            let selector = if facts.remote_claim.is_none() {
                "claimless"
            } else {
                "exact_claim"
            };
            return Ok(RequestIdentity {
                owner: stamp.owner(),
                requester: stamp.label().into(),
                subject: Subject {
                    agent_id: None,
                    head_agent_id: String::new(),
                    via_worker: false,
                    worker_title: None,
                    label: federated::holder_label(facts, selector)
                        .unwrap_or_else(|| facts.peer_name.clone()),
                    federated: Some(
                        serde_json::to_value(federated::display_facts(facts))
                            .expect("federated facts serialization"),
                    ),
                },
                resolved_name: None,
                // Remote scopes must never drive local-agent notices or session checks.
                asker: None,
                head: None,
                quick_session: false,
            });
        }
        // These cards are the filing module's own, not an agent's.
        if request.kind == "config_plan"
            || request.grant.is_some()
            || request.sign_in.is_some()
            || (request.kind == "consent" && is_prefrontal_principal(stamp.label()))
        {
            let mut subject = Subject {
                agent_id: None,
                head_agent_id: String::new(),
                label: requester_name(stamp.label())
                    .unwrap_or(stamp.label())
                    .into(),
                via_worker: false,
                worker_title: None,
                federated: None,
            };
            let mut resolved_name = None;
            // The module may name the agent that met the missing permission. The
            // person then sees who asks, and the card stays the module's own.
            if let Some(asked_by) = &request.asked_by {
                let agent_id = &asked_by.agent_id;
                let agent = self.inner.options.resolver.resolve(agent_id).await;
                let agent = agent.ok().flatten();
                if !agent.as_ref().is_some_and(|agent| agent.retired) {
                    subject.agent_id = Some(agent_id.clone());
                    subject.head_agent_id.clone_from(agent_id);
                    // Without a name, the card shows the module's name instead of a bare id.
                    resolved_name = agent.and_then(|agent| agent.name);
                }
            }
            return Ok(RequestIdentity {
                owner: stamp.owner(),
                requester: stamp.label().into(),
                subject,
                resolved_name,
                asker: None,
                head: None,
                quick_session: stamp.quick_session(),
            });
        }
        if let (Some(body), VAULT) = (&request.secret_use, stamp.label()) {
            return self.vault_secret_use_identity(stamp, body).await;
        }
        if let Some(body) = &request.secret_use {
            let scope = stamp.scope.as_ref().ok_or_else(|| stamp.refuse())?;
            let statements = body.statements()?;
            if let Some(index) = statements.iter().position(|s| s.is_fleet()) {
                return Err(Refusal::new(
                    "elicitation_requester_refused",
                    format!("secret_use.items[{index}].statement_b64url: only {VAULT} may file fleet statements"),
                ));
            }
            if statements.iter().any(|s| s.is_local()) && stamp.label() != "reserved:aft" {
                return Err(stamp.refuse());
            }
            if statements.iter().any(|s| {
                if scope.kind == subc_protocol::scope::ScopeKind::Worker {
                    s.agent_id().is_some()
                        && s.agent_id() != scope.attributes.on_behalf_of_agent.as_deref()
                } else {
                    s.agent_id() != scope.attributes.agent_id.as_deref()
                }
            }) {
                return Err(
                    invalid("secret use agent_id must match the stamped agent_id")
                        .reason("agent_id_mismatch"),
                );
            }
        }
        if let Some(body) = &request.manifest_binding {
            let scope_agent = stamp
                .scope
                .as_ref()
                .and_then(|scope| scope.attributes.agent_id.as_deref());
            for agent in [
                scope_agent,
                (!stamp.carried_agent_id.is_empty()).then_some(stamp.carried_agent_id.as_str()),
            ]
            .into_iter()
            .flatten()
            {
                if agent != body.agent_id {
                    return Err(invalid(
                        "manifest_binding.agent_id must match the daemon-stamped agent_id",
                    )
                    .reason("agent_id_mismatch"));
                }
            }
        }
        let sandbox_escape = request.sandbox_escape.is_some();
        let sandbox_agent = sandbox_escape
            .then(|| stamp.sandbox_escape_agent())
            .flatten();
        let agent_source = if stamp.label() == "reserved:aft" && request.kind == "consent" {
            stamp.scope.as_ref().ok_or_else(|| stamp.refuse())?;
            SubjectAgent::Carried
        } else if sandbox_escape
            || matches!(request.kind.as_str(), "manifest_binding" | "secret_use")
            || (stamp.label() == "reserved:basal"
                && matches!(request.kind.as_str(), "flow_install" | "package"))
        {
            SubjectAgent::FromScope
        } else {
            requester_admission(stamp.label())
                .map_or(SubjectAgent::Never, |admission| admission.agent)
        };
        // The card of a plain local program says that nothing vouches for it. A
        // worker's scope lets the program run beside the worker, but the agent
        // didn't write its text.
        let unverified = stamp.label() == "direct";
        let carrier = agent_source == SubjectAgent::Carried;
        let from_scope = agent_source == SubjectAgent::FromScope;
        let worker_head = if sandbox_escape && sandbox_agent.is_none()
            || (!sandbox_escape
                && !unverified
                && !matches!(request.kind.as_str(), "secret_use" | "manifest_binding")
                && (request.kind == "consent" || from_scope)
                && stamp.carried_agent_id.trim().is_empty())
        {
            match &stamp.scope {
                Some(scope)
                    if scope.kind == subc_protocol::scope::ScopeKind::Worker
                        && (sandbox_escape
                            || matches!(&scope.owner, Principal::Reserved { module_id } if is_prefrontal_module(module_id))) =>
                {
                    Some(self.worker_head(scope).await?)
                }
                _ => None,
            }
        } else {
            None
        };
        let secret_worker_scope = stamp.scope.as_ref().filter(|scope| {
            request.secret_use.is_some() && scope.kind == subc_protocol::scope::ScopeKind::Worker
        });
        // The statement is checked above, but can omit the agent for a worker.
        // Use the daemon's attribution even when the statement names no agent.
        let stamped_agent = if let Some(scope) = secret_worker_scope {
            scope
                .attributes
                .on_behalf_of_agent
                .as_deref()
                .filter(|id| !id.trim().is_empty())
        } else {
            stamp
                .scope
                .as_ref()
                .and_then(|scope| scope.attributes.agent_id.as_deref())
        };
        let agent_id = match (&worker_head, sandbox_agent) {
            (Some(head), _) => head
                .agent_id
                .as_deref()
                .filter(|id| !id.trim().is_empty())
                .ok_or_else(|| {
                    Refusal::new("access_no_head", "stamped parent head has no agent_id")
                })?,
            (None, Some((agent, _))) => agent,
            (None, _) if sandbox_escape && stamp.quick_session() => "",
            (None, _) if sandbox_escape => return Err(stamp.refuse()),
            (None, _) if request.kind == "secret_use" => stamped_agent.unwrap_or_default(),
            (None, _)
                if request.kind == "manifest_binding" && stamp.carried_agent_id.is_empty() =>
            {
                stamped_agent.unwrap_or_default()
            }
            (None, _) => &stamp.carried_agent_id,
        };
        if carrier && agent_id.trim().is_empty() {
            return Err(stamp.refuse());
        }
        let has_agent = carrier
            || worker_head.is_some()
            || (from_scope && !agent_id.trim().is_empty())
            || (request.kind == "secret_use" && stamped_agent.is_some());
        // Resolve both display names together so project reads add no serial timeout.
        let (agent, project) = tokio::join!(
            async {
                if has_agent {
                    self.inner
                        .options
                        .resolver
                        .resolve(agent_id)
                        .await
                        .ok()
                        .flatten()
                } else {
                    None
                }
            },
            async {
                let project_id = stamp.scope.as_ref()?.project_id.as_deref()?;
                let name = self.inner.options.resolver.project_name(project_id).await;
                Some((
                    name.is_some(),
                    name.unwrap_or_else(|| project_id.to_owned()),
                ))
            }
        );
        let mut resolved_name = None;
        let mut subject = if has_agent {
            if let Some(agent) = agent {
                if agent.retired {
                    return Err(Refusal::new("consent_retired", "subject agent is retired"));
                }
                resolved_name = agent.name;
            }
            Subject {
                federated: None,
                agent_id: Some(agent_id.to_owned()),
                head_agent_id: agent_id.to_owned(),
                label: resolved_name.clone().unwrap_or_else(|| agent_id.to_owned()),
                via_worker: worker_head.is_some()
                    || sandbox_agent.is_some_and(|(_, worker)| worker)
                    || secret_worker_scope.is_some(),
                worker_title: if let Some(scope) = secret_worker_scope {
                    self.worker_title(&scope.scope_ref).await
                } else {
                    None
                },
            }
        } else {
            Subject {
                federated: None,
                agent_id: None,
                head_agent_id: String::new(),
                via_worker: false,
                worker_title: None,
                label: match stamp.label() {
                    "direct" => "an unverified local process",
                    // Nothing else on the card would say where the command comes from.
                    _ if sandbox_escape && stamp.quick_session() => cingulate_store::QUICK_SESSION,
                    "reserved:basal" if request.kind == "flow_decision" => OPERATOR_DECISION,
                    label if secret_worker_scope.is_some() => {
                        requester_name(label).unwrap_or(label)
                    }
                    label => label,
                }
                .into(),
            }
        };
        if request.kind == "manifest_binding" {
            // The binding's target is shown from its statement. Subject identity
            // and any attribution still come only from the daemon's route stamp.
            subject.label = "Service Connections".into();
            resolved_name = None;
        }
        if let Some((project_named, project)) = project {
            let named = project_named && (!has_agent || resolved_name.is_some());
            // An app shows the module's name in place of a bare caller id. With a
            // project behind it the id is no longer recognised as one, so the
            // words for people have to stand here.
            if subject.label == stamp.label() {
                subject.label = if stamp.quick_session() {
                    cingulate_store::QUICK_SESSION
                } else {
                    requester_name(stamp.label()).unwrap_or(stamp.label())
                }
                .into();
            }
            subject.label = format!("{} in project {project}", subject.label);
            // The store writes a resolved name over the label of a card that is
            // already open. A label with an id in it must not replace the names
            // that the person has been reading there.
            resolved_name = named.then(|| subject.label.clone());
        }
        Ok(RequestIdentity {
            owner: stamp.owner(),
            requester: stamp.label().into(),
            quick_session: stamp.quick_session(),
            subject,
            resolved_name,
            asker: stamp.scope.as_ref().map(|scope| ScopeIdentity {
                scope_ref: scope.scope_ref.clone(),
                scope_epoch: scope.scope_epoch,
                agent_id: scope.attributes.agent_id.clone(),
            }),
            head: stamp.scope.as_ref().and_then(|scope| {
                // Attribution only: an unconfirmed parent could name the wrong head, so attribute the card to its asker.
                (scope.kind == subc_protocol::scope::ScopeKind::Worker
                    && scope.parent_state == Some(subc_protocol::scope::ParentState::Linked))
                .then_some(scope.parent.as_ref())
                .flatten()
                .filter(|parent| parent.owner == scope.owner)
                .map(|parent| ScopeIdentity {
                    scope_ref: parent.scope_ref.clone(),
                    scope_epoch: parent.scope_epoch,
                    agent_id: None,
                })
            }),
        })
    }
}
