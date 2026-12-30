//! Samples for readers of vault statements and builders of envelopes in other
//! languages: each statement with its facts, each envelope with its inputs, and
//! what is refused. Every value is invented.

use std::collections::BTreeMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cingulate_statements::{
    AccessChange, AccessGrant, Body, Coverage, Destination, Device, Duration, Envelope,
    EnvelopeError, FlowIdentity, LocalProgram, Operation, Scope, Secret, Selector, SetError,
    Statement, StatementSet, Undoable,
};
use serde_json::{json, Map, Value};

#[path = "vault_statement_cases.rs"]
mod cases;

use cases::{
    b64, envelopes, item, refused_envelopes, refused_sets, refused_statements, statements,
    APPROVAL_KEY, NOW, PAIRING,
};

pub const CORPUS: &str = "vault-statements-v1";

fn secret_facts(secret: &Secret) -> Value {
    json!({"name": secret.name, "kind": secret.kind, "incarnation": secret.incarnation})
}

fn scope_facts(scope: &Scope) -> Value {
    json!({"owner": scope.owner, "kind": scope.kind, "reference": scope.reference, "epoch": scope.epoch})
}

fn flow_facts(flow: &FlowIdentity) -> Value {
    json!({"flow_id": flow.flow_id, "version": flow.version, "code_hash": flow.code_hash,
        "install_id": flow.install_id})
}

fn coverage_facts(coverage: Coverage) -> &'static str {
    match coverage {
        Coverage::Scope => "scope",
        Coverage::AgentAndWorkers => "agent_and_workers",
        other => panic!("no sample has {other:?}"),
    }
}

fn duration_facts(durations: &[Duration]) -> Vec<&'static str> {
    durations.iter().map(|duration| duration.as_str()).collect()
}

fn destination_facts(destination: &Destination) -> Value {
    match destination {
        Destination::ApiKey {
            rules,
            location,
            methods,
            flat,
        } => {
            let rules: Vec<_> = rules
                .iter()
                .map(|rule| {
                    let mut facts = json!({"host": rule.host, "path_prefix": rule.path_prefix});
                    if let Some(port) = rule.port {
                        facts["port"] = json!(port);
                    }
                    facts
                })
                .collect();
            json!({"kind": "api_key", "rules": rules, "location": location, "methods": methods,
                "flat": flat})
        }
        Destination::Login { origins } => json!({"kind": "login", "origins": origins}),
    }
}

fn grant_facts(grant: &AccessGrant) -> Value {
    let (kind, value) = match &grant.selector {
        Selector::Exact(value) => ("exact", value),
        Selector::Category(value) => ("category", value),
    };
    let operation = match grant.operation {
        Operation::Read => "read",
        Operation::List => "list",
    };
    json!({"selector": {"kind": kind, "value": value}, "operation": operation})
}

/// What a reader gets out of a statement, written with the names of the crate's
/// public fields.
fn facts(statement: &Statement) -> Value {
    let mut facts = match statement.body() {
        Body::AgentSecret(body) => json!({
            "kind": "agent_secret",
            "version": body.version,
            "member_id": body.member_id,
            "asking_member_id": body.asking_member_id,
            "scope": scope_facts(&body.scope),
            "agent_id": body.agent_id,
            "coverage": coverage_facts(body.coverage),
            "secret": secret_facts(&body.secret),
            "destination": destination_facts(&body.destination),
            "durations": duration_facts(&body.durations),
        }),
        Body::LocalProgram(body) => {
            let (program, command) = match &body.program {
                LocalProgram::Sudo {
                    secret,
                    user,
                    purpose,
                    expects,
                    undoable,
                    command,
                } => (
                    json!({"kind": "sudo", "secret": secret_facts(secret), "user": user,
                    "purpose": purpose, "expects": expects, "undoable": match undoable {
                        Undoable::Yes => "yes",
                        Undoable::No => "no",
                        Undoable::Unknown => "unknown",
                    }}),
                    Some(command),
                ),
                LocalProgram::Ssh {
                    key,
                    user,
                    host,
                    port,
                    command,
                } => (
                    json!({"kind": "ssh", "user": user, "host": host, "port": port,
                    "key": {"credential_id": key.credential_id, "incarnation": key.incarnation,
                        "fingerprint": key.fingerprint}}),
                    Some(command),
                ),
                LocalProgram::File {
                    secret,
                    run,
                    purpose,
                    expects,
                    undoable,
                } => (
                    json!({
                        "kind": "file", "secret": secret_facts(secret), "purpose": purpose, "expects": expects,
                        "undoable": match undoable {
                            Undoable::Yes => "yes",
                            Undoable::No => "no",
                            Undoable::Unknown => "unknown",
                        },
                        "run": {"path": run.path, "file": run.file, "sha256": run.sha256, "args": run.args}
                    }),
                    None,
                ),
            };
            let mut facts = json!({
                "kind": "local_program",
                "version": body.version,
                "member_id": body.member_id,
                "asking_member_id": body.asking_member_id,
                "scope": scope_facts(&body.scope),
                "agent_id": body.agent_id,
                "coverage": coverage_facts(body.coverage),
                "program": program,
                "workdir": body.workdir,
                "durations": duration_facts(&body.durations),
            });
            if let Some(command) = command {
                facts["command"] = json!(command);
            }
            facts
        }
        Body::FlowSecret(body) => json!({
            "kind": "flow_secret",
            "version": body.version,
            "member_id": body.member_id,
            "asking_member_id": body.asking_member_id,
            "flow": flow_facts(&body.flow),
            "secret": secret_facts(&body.secret),
            "destination": destination_facts(&body.destination),
            "durations": duration_facts(&body.durations),
        }),
        Body::FlowCredential(body) => json!({
            "kind": "flow_credential",
            "version": body.version,
            "member_id": body.member_id,
            "flow": flow_facts(&body.flow),
            "credential": {"id": body.credential.id, "incarnation": body.credential.incarnation,
                "name": body.credential.name},
            "destination": destination_facts(&body.destination),
            "durations": duration_facts(&body.durations),
        }),
        Body::FlowConnection(body) => json!({
            "kind": "flow_connection",
            "version": body.version,
            "member_id": body.member_id,
            "flow": flow_facts(&body.flow),
            "connection": {"connect_ref": body.connection.connect_ref, "name": body.connection.name,
                "provider": body.connection.provider},
            "destination": destination_facts(&body.destination),
            "durations": duration_facts(&body.durations),
        }),
        Body::VaultAccess(body) => {
            let change = match &body.change {
                AccessChange::Enroll {
                    proposed_name,
                    final_name,
                    display_name,
                    grants,
                } => json!({"kind": "enroll", "proposed_name": proposed_name,
                    "final_name": final_name, "display_name": display_name,
                    "grants": grants.iter().map(grant_facts).collect::<Vec<_>>()}),
                AccessChange::Grant(grant) => json!({"kind": "grant", "grant": grant_facts(grant)}),
            };
            json!({
                "kind": "vault_access",
                "computer": body.computer,
                "op_sha256": body.op_sha256,
                "principal": body.principal,
                "change": change,
                "issued_at_ms": body.issued_at_ms,
            })
        }
        other => panic!("no sample has {other:?}"),
    };
    facts["request_id"] = json!(statement.request_id());
    facts["expires_at_ms"] = json!(statement.expires_at_ms());
    facts["fleet"] = json!(statement.is_fleet());
    facts
}

/// Inputs of an envelope, as a sample writes them.
pub struct Request {
    statements: Vec<Value>,
    pub allowed: Vec<usize>,
    duration: Option<Duration>,
    pub device: Device<'static>,
    pub issued_at_ms: u64,
}

impl Request {
    pub fn new(statements: Vec<Value>, duration: Duration) -> Self {
        let fleet = statements[0].get("mode").is_some();
        Self {
            allowed: (0..statements.len()).collect(),
            statements,
            duration: Some(duration),
            device: if fleet {
                Device::ApprovalKey(APPROVAL_KEY)
            } else {
                Device::Pairing(PAIRING)
            },
            issued_at_ms: NOW,
        }
    }

    pub fn vault_access(statement: Value) -> Self {
        Self {
            duration: None,
            ..Self::new(vec![statement], Duration::Once)
        }
    }

    pub fn items(&self) -> Vec<Value> {
        self.statements.iter().map(item).collect()
    }

    pub fn describe(&self) -> Map<String, Value> {
        let device = match self.device {
            Device::Pairing(value) => json!({"pairing": value}),
            Device::ApprovalKey(value) => json!({"approval_key": value}),
        };
        let mut described = json!({
            "items": self.items(),
            "device": device,
            "issued_at_ms": self.issued_at_ms,
        });
        if let Some(duration) = self.duration {
            described["allowed"] = json!(self.allowed);
            described["duration"] = json!(duration.as_str());
        }
        described.as_object().unwrap().clone()
    }

    pub fn build(&self) -> Result<Envelope, EnvelopeError> {
        let Some(duration) = self.duration else {
            let statement = Statement::decode_b64url(&b64(&self.statements[0])).unwrap();
            return Envelope::vault_access(&statement, self.device, self.issued_at_ms);
        };
        let set = decode_set(&self.items()).unwrap();
        Envelope::secret_use(
            &set,
            &self.allowed,
            duration,
            self.device,
            self.issued_at_ms,
        )
    }
}

pub fn decode_set(items: &[Value]) -> Result<StatementSet, SetError> {
    StatementSet::decode(items.iter().map(|item| {
        (
            item["request_id"].as_str().unwrap(),
            item["statement_b64url"].as_str().unwrap(),
        )
    }))
}

fn file(cases: Value) -> Vec<u8> {
    let mut document = json!({"tag": CORPUS});
    document
        .as_object_mut()
        .unwrap()
        .extend(cases.as_object().unwrap().clone());
    let mut bytes = serde_json::to_vec_pretty(&document).unwrap();
    bytes.push(b'\n');
    bytes
}

/// The three sample files, by name.
pub fn generate() -> BTreeMap<String, Vec<u8>> {
    let read: Vec<_> = statements()
        .into_iter()
        .map(|(name, value)| {
            let encoded = b64(&value);
            let statement = Statement::decode_b64url(&encoded)
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            json!({"name": name, "v": value["v"], "statement_b64url": encoded,
                "sha256": statement.sha256(), "facts": facts(&statement)})
        })
        .collect();
    let built: Vec<_> = envelopes()
        .into_iter()
        .map(|(name, request)| {
            let envelope = request
                .build()
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            let mut case = request.describe();
            case.insert("name".into(), json!(name));
            case.insert("envelope_b64url".into(), json!(envelope.b64url()));
            case.insert("sha256".into(), json!(envelope.sha256()));
            case
        })
        .collect();
    let statements: Vec<_> = refused_statements()
        .into_iter()
        .map(|(name, text)| {
            let encoded = URL_SAFE_NO_PAD.encode(text);
            let error = Statement::decode_b64url(&encoded).expect_err(name);
            json!({"name": name, "statement_b64url": encoded, "error": error.name()})
        })
        .collect();
    let sets: Vec<_> = refused_sets()
        .into_iter()
        .map(|(name, items)| {
            let refusal = decode_set(&items).expect_err(name);
            json!({"name": name, "items": items, "index": refusal.index,
                "error": refusal.error.name()})
        })
        .collect();
    let envelopes: Vec<_> = refused_envelopes()
        .into_iter()
        .map(|(name, request)| {
            let error = request.build().expect_err(name);
            let mut case = request.describe();
            case.insert("name".into(), json!(name));
            case.insert("error".into(), json!(error.name()));
            case
        })
        .collect();
    BTreeMap::from([
        ("statements.json".into(), file(json!({"cases": read}))),
        ("envelopes.json".into(), file(json!({"cases": built}))),
        (
            "refusals.json".into(),
            file(json!({"statements": statements, "cards": sets, "envelopes": envelopes})),
        ),
    ])
}
