use std::{collections::BTreeSet, time::Duration};

use cingulate_decode::Refusal;
use cingulate_grant::{render, Name, Names};
use cingulate_store::ElicitationRecord;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::Handler;

const NAME_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Deserialize)]
struct Computer {
    machine_id: String,
    #[serde(rename = "fingerprint")]
    _fingerprint: String,
    name: Option<String>,
}

#[derive(Deserialize)]
struct ComputersRead {
    #[serde(rename = "self")]
    local: Computer,
    computers: Vec<Computer>,
}

impl Handler {
    /// Resolve grant display names outside the store lock. Computers come from
    /// Callosum; agent, project and subject authorities can be added here when
    /// available. A missing name never changes what a card would grant.
    pub(super) async fn grant_card_names(
        &self,
        method: &str,
        operator_surface: bool,
        id: Option<&str>,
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
        for record in records {
            if let Some(grant) = record.request.grant {
                machine_ids.extend(grant.payload()?.computers().iter().cloned());
            }
        }
        if machine_ids.is_empty() {
            return Ok(Names::default());
        }
        let runtime = self.permissions_runtime();
        let reply = tokio::time::timeout(
            NAME_TIMEOUT,
            runtime.call(
                "callosum",
                "callosum.computers_read",
                json!({"machine_ids":machine_ids}),
            ),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .and_then(|value| serde_json::from_value::<ComputersRead>(value).ok());
        let mut names = Names::default();
        if let Some(reply) = reply {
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
        Ok(names)
    }
}

pub(super) fn project(
    mut value: Value,
    record: &ElicitationRecord,
    names: &Names,
) -> Result<Value, Refusal> {
    if let Some(grant) = &record.request.grant {
        value["grant"]["card"] = json!(render(&grant.payload()?, names));
    }
    Ok(value)
}

pub(super) fn check_answer(choice: &str, params: &Value) -> Result<(), Refusal> {
    let invalid = |message| Refusal::new("elicitation_invalid_answer", message);
    if choice == "approve" {
        return Err(invalid(cingulate_store::GRANT_APPROVAL_UNAVAILABLE));
    }
    if params.get("grantSignature").is_some() {
        return Err(invalid("decline must not carry grantSignature"));
    }
    if params.as_object().is_some_and(|fields| {
        fields.keys().any(|key| {
            !matches!(
                key.as_str(),
                "elicitationId" | "choiceId" | "clientFeatures"
            )
        })
    }) {
        return Err(invalid(
            "grant decline takes only an id, a choice and clientFeatures",
        ));
    }
    Ok(())
}
