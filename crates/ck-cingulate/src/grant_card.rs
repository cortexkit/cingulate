use std::{collections::BTreeSet, time::Duration};

use cingulate_decode::{GrantSignature, Refusal};
use cingulate_grant::{render, Holder, Name, Names};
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
        show_groups: bool,
        show_secrets: bool,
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
                let payload = grant.payload()?;
                if (!payload.requires_groups_feature() || show_groups)
                    && (!payload.requires_secrets_feature() || show_secrets)
                {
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
            }
        }
        Ok(self.lookup_grant_computers(machine_ids).await.0)
    }

    pub(super) async fn lookup_grant_computers(
        &self,
        machine_ids: BTreeSet<String>,
    ) -> (Names, Option<String>) {
        if machine_ids.is_empty() {
            return (Names::default(), None);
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
        let mut local = None;
        if let Some(reply) = reply {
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
    use subc_client_rs::consumer::CatalogList;

    use super::*;
    use crate::{Options, PermissionsCallError, PermissionsRuntime};

    struct ComputersReply {
        ids: Vec<String>,
        reply: Value,
    }

    #[async_trait]
    impl PermissionsRuntime for ComputersReply {
        async fn catalog(&self) -> Result<CatalogList, String> {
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
