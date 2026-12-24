//! Automation install cards that carry the vault's prepared grant rows,
//! recorded from the real handler. The first cases' grant records are
//! synthetic: built with `cingulate-grant`'s encoder in the shape the vault
//! sends. The `vault-declared` and `fleet-*` cases carry grant and statement
//! bytes from the vault's tagged `connect-flow-v2.1` replies.

use std::{collections::BTreeMap, fs, sync::Arc};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_grant::{
    Action, Decision, Effect, GrantInput, GrantPayload, Holder, RowInput, SecretDestination,
    SecretKind, Subject, SubjectKind,
};
use ck_cingulate::{PermissionsCallError, PermissionsCatalog, PermissionsRuntime, Stamp};
use cortexkit_fleet_records::{Computers, Grant, Record};
use serde_json::{json, value::RawValue, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::HandlerOutcome;

use crate::{
    grant_card::{self, capture, DELIVERY, NOW},
    grant_card_v2::sign_scalar,
    support::{corpus, historical_reply, Fixture},
    watch_pending::{Watch, INSTANCE},
};

#[path = "connect_flow_samples.rs"]
mod connect_flow_samples;
#[allow(dead_code)]
#[path = "flow_install_grants_v2.rs"]
pub mod v2;

pub const CORPUS: &str = "flow-install-grants-v1";
/// Automations' served flow install filing, whose shape the `vault-*` cases follow.
const AUTOMATIONS_CORPUS: &str = "basal-flow-install-cards-served-v1.2";
const LOCAL: &str = "10000000000000000000000000000000";
const PAIRED: &str = "20000000000000000000000000000000";
const CODE_HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const SECRET: &str = "secret-use-approval";
const GRANTS: &str = "flow-install-grants";
const FEATURES: [&str; 2] = [SECRET, GRANTS];
// A card with statement entries next to grant entries also needs this feature.
const ENTRIES: &str = "flow-install-entry-statements";
const FLEET: &str = "flow-install-fleet-statements";
const FLEET_CORPUS: &str = "connect-flow-v2.1";
const FLEET_LOCAL: &str = "0000000000000000000000000000000b";
// An app that reads saved-key and connection statements but not grant entries.
const OLD_FEATURES: [&str; 2] = [SECRET, "flow-install-entry-statements"];

/// Connected Devices' reply naming this computer and one paired computer.
struct ConnectedDevices {
    available: bool,
    this_computer: &'static str,
}

#[async_trait]
impl PermissionsRuntime for ConnectedDevices {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        // Without a module list the served cards say `signatureList: false`, which
        // the helpers here leave out: this set is older than the member.
        Err("no module list".into())
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        _params: Value,
    ) -> Result<Value, PermissionsCallError> {
        // An answer also asks for the device's name. This set is older than that.
        if (module, method) == ("callosum", "callosum.device_names") {
            return Err(PermissionsCallError::Refused("unknown_method".into()));
        }
        assert_eq!((module, method), ("callosum", "callosum.computers_read"));
        if !self.available {
            return Err(PermissionsCallError::Refused("unknown_method".into()));
        }
        Ok(json!({
            "self":{"machine_id":self.this_computer,"fingerprint":"78".repeat(32),"name":"Study computer"},
            "computers":[{"machine_id":PAIRED,"fingerprint":"90".repeat(32),"name":"Travel computer"}]
        }))
    }
}

fn holder(machine_id: &str, version: i64) -> Holder {
    Holder::Flow {
        machine_id: machine_id.into(),
        flow_id: "daily-fetch".into(),
        install_id: "install-A".into(),
        version,
        code_hash: CODE_HASH.into(),
    }
}

fn action(id: &str, label: &str, effect: Effect, digest: &str) -> Action {
    Action {
        id: id.into(),
        effect,
        label: label.into(),
        definition_digest: digest.into(),
    }
}

fn secret_row(id: &str, kind: SecretKind, r#use: Value) -> RowInput {
    RowInput {
        holder: holder(LOCAL, 7),
        methods: (kind == SecretKind::AgentApiKey).then(|| vec!["GET".into(), "POST".into()]),
        subject: Subject {
            kind: SubjectKind::Secret,
            id: id.into(),
            destination: Some(SecretDestination {
                kind,
                r#use,
                machine_id: None,
            }),
        },
        actions: vec![action(
            "use",
            "Use this secret",
            Effect::Send,
            "68830269f3dbeae0fb95c89a3522b703a9dde4cfd673c99db667954f3e4f8bbe",
        )],
        groups: vec![],
        resource: None,
    }
}

fn api_key() -> RowInput {
    secret_row(
        "github-token",
        SecretKind::AgentApiKey,
        json!({"host":"api.github.com","path_prefix":"/repos","location":"authorization_bearer"}),
    )
}

fn site_login() -> RowInput {
    secret_row(
        "site-password",
        SecretKind::SiteLogin,
        json!({"origin":"https://accounts.example.com"}),
    )
}

fn saved_key() -> RowInput {
    RowInput {
        holder: holder(LOCAL, 7),
        methods: Some(vec!["GET".into()]),
        subject: Subject {
            kind: SubjectKind::Credential,
            id: "credential:tokenkey:appstoreconnect".into(),
            destination: Some(SecretDestination {
                kind: SecretKind::AgentApiKey,
                r#use: json!({"host":"api.appstoreconnect.apple.com","path_prefix":"/v1","location":"authorization_bearer"}),
                machine_id: None,
            }),
        },
        actions: vec![action(
            "use-token",
            "Use App Store Connect key",
            Effect::Send,
            &"ab".repeat(32),
        )],
        groups: vec![],
        resource: None,
    }
}

fn connection() -> RowInput {
    RowInput {
        holder: holder(LOCAL, 7),
        methods: None,
        subject: Subject {
            kind: SubjectKind::Connection,
            id: "connection:github".into(),
            destination: None,
        },
        actions: vec![action(
            "repos.read",
            "Read repositories",
            Effect::Read,
            &"cd".repeat(32),
        )],
        groups: vec![],
        resource: None,
    }
}

/// One grant entry: the vault's prepared record and its one-row payload, as
/// the exact bytes the filing carries.
struct Prepared {
    request_id: String,
    record: Grant,
    record_bytes: Vec<u8>,
    payload_bytes: Vec<u8>,
}

impl Prepared {
    fn new(n: u8, row: RowInput) -> Self {
        Self::with(n, n, vec![row], "claustrum")
    }

    fn with(n: u8, id: u8, rows: Vec<RowInput>, issuer: &str) -> Self {
        Self::from_input(
            n,
            GrantInput {
                grant_id: format!("{id:02x}").repeat(16),
                issuer: issuer.into(),
                decision: Decision::Use,
                rows,
                computers: vec![LOCAL.into()],
                expires_at_ms: None,
                replaces: vec![],
            },
        )
    }

    fn from_input(n: u8, input: GrantInput) -> Self {
        let issued_at_ms = NOW - 1_000;
        let payload = GrantPayload::encode(input, issued_at_ms as i64).unwrap();
        let record = Grant {
            id: payload.grant_id().into(),
            fleet_id: "12".repeat(16),
            issuer: payload.issuer().into(),
            computers: Computers::Listed(vec![LOCAL.into()]),
            payload_digest: payload.payload_digest(),
            issued_at_ms,
            deliver_until_ms: DELIVERY,
        };
        Self {
            request_id: format!("01HF7YAT0000000000000000{n:02}"),
            record_bytes: Record::Grant(record.clone()).canonical_bytes().unwrap(),
            payload_bytes: payload.canonical_bytes().to_vec(),
            record,
        }
    }

    /// The grant member of a recorded vault reply, kept as the vault's bytes.
    fn from_vault(reply: &Value) -> Self {
        let decode = |field: &str| {
            URL_SAFE_NO_PAD
                .decode(reply["grant"][field].as_str().unwrap())
                .unwrap()
        };
        let record_bytes = decode("record_b64url");
        let Record::Grant(record) = Record::decode(&record_bytes).unwrap() else {
            panic!("the vault's grant record is not a fleet-grant/v1 record")
        };
        // The device signs the decoded record, so it must re-encode to the
        // vault's bytes for the signature to cover what the vault sent.
        assert_eq!(
            Record::Grant(record.clone()).canonical_bytes().unwrap(),
            record_bytes
        );
        Self {
            request_id: reply["request_id"].as_str().unwrap().into(),
            record,
            record_bytes,
            payload_bytes: decode("payload_b64url"),
        }
    }

    fn entry(&self) -> Value {
        json!({"request_id":self.request_id,"grant":{
            "record_b64url":URL_SAFE_NO_PAD.encode(&self.record_bytes),
            "payload_b64url":URL_SAFE_NO_PAD.encode(&self.payload_bytes),
        }})
    }

    /// A device signature over the record, made as a grant card's is.
    fn sign(&self, scalar: u8) -> (Value, String) {
        let (signer, public_key, signature) =
            sign_scalar(&Record::Grant(self.record.clone()), [scalar; 32]);
        (
            json!({"grant_id":self.record.id,"signer":signer,
                "signature_b64url":URL_SAFE_NO_PAD.encode(signature)}),
            public_key,
        )
    }
}

fn card(entries: &[Value]) -> Value {
    json!({
        "kind":"flow_install", "title":"Install daily-fetch",
        "prompt":"Review the automation and the vault access it will use.",
        "options":[{"id":"install","label":"Install","effect":"grant"},{"id":"decline","label":"Decline","effect":"decline"}],
        "default":"decline", "on_expiry":"deny", "urgency":"normal", "material_damage":false,
        "late_execution":"notify_only", "scope":{}, "target":{"kind":"flow","label":"daily-fetch"},
        "flow_install":{"flow":"daily-fetch",
            "flow_identity":{"flow_id":"daily-fetch","install_id":"install-A","version":7,"code_hash":CODE_HASH},
            "secrets":entries}
    })
}

fn filing(grants: &[Prepared]) -> Value {
    card(&grants.iter().map(Prepared::entry).collect::<Vec<_>>())
}

fn cases() -> [(&'static str, Vec<Prepared>); 3] {
    [
        ("one-key", vec![Prepared::new(11, api_key())]),
        (
            "two-keys",
            vec![
                Prepared::new(11, api_key()),
                Prepared::new(12, site_login()),
            ],
        ),
        (
            "saved-key-and-connection",
            vec![
                Prepared::new(13, saved_key()),
                Prepared::new(14, connection()),
            ],
        ),
    ]
}

/// A filing and what its approval needs.
pub struct Card {
    body: Value,
    /// Each grant entry with its position in `flow_install.secrets`.
    grants: Vec<(usize, Prepared)>,
    /// The id of the card's `grant` option.
    approve: &'static str,
    expires_at_ms: u64,
    /// The features every reader of the card declares.
    features: Vec<&'static str>,
    /// The machine id Connected Devices reports for this computer.
    this_computer: &'static str,
}

impl Card {
    fn synthetic(grants: Vec<Prepared>) -> Self {
        Self {
            body: filing(&grants),
            grants: grants.into_iter().enumerate().collect(),
            approve: "install",
            expires_at_ms: DELIVERY,
            features: FEATURES.to_vec(),
            this_computer: LOCAL,
        }
    }

    /// Whether the card's statements go into the vault's approval envelope
    /// (`vault_envelope` in `SignedThings`). Cards with grant entries only
    /// carry fleet statements.
    fn has_fleet_envelope(&self) -> bool {
        self.body["flow_install"]["secrets"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry.get("statement_b64url").is_some())
    }

    /// Whether approving this card signs two or more things: its grant records
    /// plus the vault's envelope when a fleet statement is on the card.
    fn takes_list(&self) -> bool {
        let count = self.grants.len() + usize::from(self.has_fleet_envelope());
        !self.grants.is_empty() && count >= 2
    }

    /// The record digests and, when the card has one, the vault envelope's
    /// digest. Approvals only counts the extra digest on a fleet card; it
    /// never receives the envelope itself.
    fn list_digests(&self) -> Vec<String> {
        let mut digests: Vec<String> = self
            .grants
            .iter()
            .map(|(_, grant)| v2::list_signature::record_digest(&grant.entry()["grant"]))
            .collect();
        if self.has_fleet_envelope() {
            let envelope = self.envelope(PAIRED).expect("statements present");
            let bytes = URL_SAFE_NO_PAD.decode(envelope).unwrap();
            digests.push(format!("{:x}", Sha256::digest(bytes)));
        }
        digests
    }

    /// The statement entries' envelope, made by the answering paired device,
    /// or `None` when the card has no statement entries.
    fn envelope(&self, device: &str) -> Option<String> {
        let items: Vec<_> = self.body["flow_install"]["secrets"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|entry| {
                let bytes = URL_SAFE_NO_PAD
                    .decode(entry.get("statement_b64url")?.as_str().unwrap())
                    .unwrap();
                Some(json!({"request_id":entry["request_id"],
                    "statement_sha256":format!("{:x}", Sha256::digest(bytes))}))
            })
            .collect();
        (!items.is_empty()).then(|| {
            let envelope = json!({"v":"ck-secret-use-envelope/v1","decision":"allow",
                "device_fingerprint":device,"duration":"version","grant_expires_at_ms":0,
                "issued_at_ms":NOW,"items":items});
            URL_SAFE_NO_PAD.encode(serde_jcs::to_vec(&envelope).unwrap())
        })
    }
}

/// A manifest secret as Automations declares it. The flow identity, reader
/// features and catalog's connect reference belong only to the vault request;
/// a provider secret is identified by its provider, not by a saved-key name.
fn manifest_secret(request: &Value) -> Value {
    let mut secret = request.clone();
    let fields = secret.as_object_mut().unwrap();
    fields.remove("client_features");
    fields.remove("connect_ref");
    fields.remove("flow");
    if fields.contains_key("provider") {
        fields.remove("name");
    }
    secret
}

/// The network and secret capability rows Automations derives from a manifest.
/// Each row's lines are sorted, and the rows belong immediately before
/// `Notifies` in the served install sample's capability list.
fn manifest_capability_rows(manifest: &Value) -> Vec<Value> {
    let mut web: Vec<_> = manifest["net"]["fetch"]
        .as_array()
        .unwrap()
        .iter()
        .map(|fetch| {
            let methods = fetch["methods"]
                .as_array()
                .unwrap()
                .iter()
                .map(|method| method.as_str().unwrap())
                .collect::<Vec<_>>()
                .join(", ");
            format!("{} ({methods})", fetch["host"].as_str().unwrap())
        })
        .collect();
    web.sort();
    let mut secrets: Vec<_> = manifest["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|secret| {
            let description = if let Some(provider) = secret["provider"].as_str() {
                format!("{provider} provider")
            } else if let Some(credential) = secret["credential"].as_str() {
                format!(
                    "{} (credential {credential})",
                    secret["name"].as_str().unwrap()
                )
            } else {
                secret["name"].as_str().unwrap().to_owned()
            };
            format!(
                "{description} for {}",
                secret["target"]["host"].as_str().unwrap()
            )
        })
        .collect();
    secrets.sort();
    let mut rows = Vec::new();
    if !web.is_empty() {
        rows.push(json!({"label":"Reaches the web","value":web.join("\n")}));
    }
    if !secrets.is_empty() {
        rows.push(json!({"label":"Uses secrets","value":secrets.join("\n")}));
    }
    rows
}

/// An install filing shaped like Automations' served flow install sample,
/// for the automation the vault requests name, carrying `entries`.
fn automations_filing(
    identity: &Value,
    explanation: &str,
    secrets: &[Value],
    entries: Vec<Value>,
) -> Value {
    let sample: Value = serde_json::from_slice(
        &fs::read(corpus(AUTOMATIONS_CORPUS).join("flow-secrets-request.json")).unwrap(),
    )
    .unwrap();
    let mut body = sample["params"].clone();
    let flow_id = identity["flow_id"].as_str().unwrap();
    let version = identity["version"].as_u64().unwrap();
    let code_hash = identity["code_hash"].as_str().unwrap();
    let fetch: Vec<_> = secrets
        .iter()
        .map(|secret| json!({"host":secret["target"]["host"],"methods":secret["methods"]}))
        .collect();
    let manifest = json!({"explanation":explanation,"id":flow_id,"net":{"fetch":fetch},
        "purpose":sample_manifest(&sample)["purpose"],"secrets":secrets,
        "trigger":sample_manifest(&sample)["trigger"],"version":version});
    let capability_rows = manifest_capability_rows(&manifest);
    let prompt_name = manifest.get("title").and_then(Value::as_str).map_or_else(
        || manifest["id"].as_str().unwrap().replace('-', " "),
        str::to_owned,
    );
    body["args_digest"] = json!(code_hash);
    body["binding"] =
        json!({"attempt":1,"code_hash":code_hash,"flow_id":flow_id,"version":version});
    body["dedup_key"] = json!(format!("flow_install:{flow_id}:{version}:1:{code_hash}"));
    body["explanation"]["text"] = json!(explanation);
    let rows = body["capabilities"]["rows"].as_array_mut().unwrap();
    let notifies = rows
        .iter()
        .position(|row| row["label"] == "Notifies")
        .unwrap();
    rows.splice(notifies..notifies, capability_rows);
    for fact in body["facts"].as_array_mut().unwrap() {
        let value = match fact["label"].as_str().unwrap() {
            "Code hash" => json!(code_hash),
            "Flow" => json!(flow_id),
            "Version" => json!(version.to_string()),
            _ => continue,
        };
        fact["value"] = value;
    }
    let install = &mut body["flow_install"];
    install["code_hash"] = json!(code_hash);
    install["flow_id"] = json!(flow_id);
    install["flow_identity"] = identity.clone();
    install["manifest_json"] = json!(serde_json::to_string(&manifest).unwrap());
    install["secrets"] = json!(entries);
    install["version"] = json!(version);
    body["prompt"] = json!(format!("Install {prompt_name}?"));
    body["target"]["label"] = json!(format!("{flow_id} v{version}"));
    body
}

fn sample_manifest(sample: &Value) -> Value {
    serde_json::from_str(
        sample["params"]["flow_install"]["manifest_json"]
            .as_str()
            .unwrap(),
    )
    .unwrap()
}

/// A fleet install with no statement entry, using the saved-key grant from
/// the mixed case.
fn vault_declared(source: &Value, machine: &'static str) -> Card {
    let call = connect_flow_samples::requests(source, "mixed-flow-and-connection-batch")[0];
    let grant = Prepared::from_vault(&call["reply"]);
    assert_eq!(grant.entry()["grant"], call["reply"]["grant"]);
    Card {
        body: automations_filing(
            &call["request"]["flow"],
            "Fetches the daily release data with a saved API key.",
            &[manifest_secret(&call["request"])],
            vec![grant.entry()],
        ),
        grants: vec![(0, grant)],
        approve: "approve",
        expires_at_ms: call["reply"]["deliver_until_ms"].as_u64().unwrap(),
        features: FEATURES.to_vec(),
        this_computer: machine,
    }
}

fn fleet_statement(reply: &Value) -> Value {
    assert_eq!(reply["status"], "approval_required");
    json!({"request_id":reply["request_id"],"statement_b64url":reply["statement_b64url"]})
}

fn fleet_cases(source: &Value, machine: &'static str) -> [(&'static str, &'static str, Card); 3] {
    [
        ("fleet-connect-only", "connection-item"),
        (
            "fleet-bound-credential",
            "fleet-bound-credential-v2-granted",
        ),
        (
            "fleet-mixed-flow-and-connection-batch",
            "mixed-flow-and-connection-batch",
        ),
    ]
    .map(|(name, case)| {
        let calls = connect_flow_samples::requests(source, case);
        let mut grants = Vec::new();
        let mut entries = Vec::new();
        let mut secrets = Vec::new();
        let mut deadline = u64::MAX;
        let flow = &calls[0]["request"]["flow"];
        for (index, call) in calls.iter().enumerate() {
            let reply = &call["reply"];
            assert_eq!(call["request"]["flow"], *flow);
            secrets.push(manifest_secret(&call["request"]));
            let expiry = if reply.get("grant").is_some() {
                let grant = Prepared::from_vault(reply);
                let entry = grant.entry();
                assert_eq!(entry["grant"], reply["grant"]);
                entries.push(entry);
                grants.push((index, grant));
                reply["deliver_until_ms"].as_u64().unwrap()
            } else {
                entries.push(fleet_statement(reply));
                reply["expires_at_ms"].as_u64().unwrap()
            };
            deadline = deadline.min(expiry);
        }
        let features = if grants.is_empty() {
            vec![SECRET, ENTRIES, FLEET]
        } else {
            vec![SECRET, GRANTS, ENTRIES, FLEET]
        };
        let body = automations_filing(flow, "Fetches the daily release data.", &secrets, entries);
        (
            name,
            case,
            Card {
                body,
                grants,
                approve: "approve",
                expires_at_ms: deadline,
                features,
                this_computer: machine,
            },
        )
    })
}

fn basal() -> Stamp {
    grant_card::filer("basal")
}

async fn fixture(available: bool) -> Fixture {
    fixture_on(available, LOCAL).await
}

async fn fixture_on(available: bool, this_computer: &'static str) -> Fixture {
    let f = grant_card::fixture().await;
    f.pin_store_instance(INSTANCE);
    f.handler
        .set_permissions_runtime(Arc::new(ConnectedDevices {
            available,
            this_computer,
        }));
    f
}

fn features(list: &[&str]) -> Value {
    json!({"clientFeatures":list})
}

fn answer(id: &str, choice: &str, signatures: Option<Value>) -> Value {
    answer_with(id, choice, signatures, &FEATURES)
}

fn answer_with(id: &str, choice: &str, signatures: Option<Value>, list: &[&str]) -> Value {
    let mut params = json!({"elicitationId":id,"choiceId":choice,"clientFeatures":list});
    if let Some(signatures) = signatures {
        params["grantSignatures"] = signatures;
    }
    params
}

fn outbox(f: &Fixture) -> Vec<(String, Vec<u8>, String)> {
    let sql = f.sql();
    let mut statement = sql
        .prepare("SELECT grant_id, container, state FROM grant_card_outbox ORDER BY grant_id")
        .unwrap();
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// The container holds the stored record and payload bytes, unchanged, with
/// the answering device's signature.
fn assert_container(encoded: &Value, grant: &Prepared, signature: &Value) {
    let bytes = URL_SAFE_NO_PAD.decode(encoded.as_str().unwrap()).unwrap();
    let wire: BTreeMap<String, &RawValue> = serde_json::from_slice(&bytes).unwrap();
    let text = |field: &str| -> Vec<u8> {
        let text: &str = serde_json::from_str(wire[field].get()).unwrap();
        URL_SAFE_NO_PAD.decode(text).unwrap()
    };
    assert_eq!(wire["record"].get().as_bytes(), grant.record_bytes);
    assert_eq!(text("payload"), grant.payload_bytes);
    assert_eq!(
        text("signature"),
        URL_SAFE_NO_PAD
            .decode(signature["signature_b64url"].as_str().unwrap())
            .unwrap()
    );
}

/// List, get, watch and approve on one route, then the requester's read with
/// its containers; and a decline on a fresh store. A choice that signs one
/// record uses one `grantSignatures` entry; a choice that signs several uses
/// `grantListSignature`. Home statements get an envelope from paired devices.
/// Fleet statements and the local Desktop carry no envelope on the card answer.
async fn served(card: &Card, operator: &Stamp, scalar: u8, envelope_device: Option<&str>) -> Value {
    let f = fixture_on(true, card.this_computer).await;
    let body = card.body.clone();
    let current = features(&card.features);
    let mut watch = Watch::open(&f.handler, operator, current.clone());
    let reread = watch.next_value().await;
    assert_eq!(reread, json!({"type":"reread"}));
    let file = capture(&f, &basal(), "consent.request", body.clone()).await;
    let id = file["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("filing: {file}"))
        .to_owned();
    let get = capture(
        &f,
        operator,
        "consent.get",
        json!({"elicitationId":id,"clientFeatures":card.features}),
    )
    .await;
    let served = &get["reply"]["result"];
    assert_eq!(served["default"], "decline", "{get}");
    assert_eq!(served["expiresAtMs"], card.expires_at_ms);
    assert_eq!(
        served["flowInstall"]["secrets"].as_array().unwrap().len(),
        body["flow_install"]["secrets"].as_array().unwrap().len()
    );
    for (filed, served) in body["flow_install"]["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .zip(served["flowInstall"]["secrets"].as_array().unwrap())
    {
        if let Some(statement) = filed.get("statement_b64url") {
            assert_eq!(served["request_id"], filed["request_id"]);
            assert_eq!(&served["statement_b64url"], statement);
        }
    }
    for (index, grant) in &card.grants {
        let entry = &served["flowInstall"]["secrets"][index];
        assert_eq!(entry["request_id"], grant.request_id);
        assert_eq!(
            entry["grant"]["record_b64url"],
            grant.entry()["grant"]["record_b64url"]
        );
        assert_eq!(
            entry["grant"]["payload_b64url"],
            grant.entry()["grant"]["payload_b64url"]
        );
        let rows = entry["grant"]["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0]["holder"]["flow"]["computer"]["name"],
            "Study computer"
        );
    }
    let changed = historical_reply(watch.next_value().await);
    assert_eq!(changed["type"], "changed");
    assert_eq!(changed["card"], *served);
    let list = capture(&f, operator, "consent.list_pending", current.clone()).await;
    assert_eq!(list["reply"]["result"]["records"], json!([served]));

    let signed: Vec<_> = card
        .grants
        .iter()
        .enumerate()
        .map(|(index, (_, grant))| grant.sign(scalar + index as u8))
        .collect();
    let list_device = v2::list_signature::Device::p256(scalar);
    let mut params = answer_with(&id, card.approve, None, &card.features);
    if card.takes_list() {
        params["grantListSignature"] = list_device.sign_list(&card.list_digests());
    } else if !signed.is_empty() {
        params["grantSignatures"] = json!(signed
            .iter()
            .map(|(signature, _)| signature.clone())
            .collect::<Vec<_>>());
    }
    let public_keys: Vec<String> = if card.takes_list() {
        vec![v2::list_signature::encode(&list_device.public_key())]
    } else {
        signed.iter().map(|(_, key)| key.clone()).collect()
    };
    let sent_list = params.get("grantListSignature").cloned();
    let envelope = envelope_device
        .filter(|_| !card.features.contains(&FLEET))
        .and_then(|device| card.envelope(device));
    if let Some(envelope) = &envelope {
        params["envelope_b64url"] = json!(envelope);
    }
    let approve = capture(&f, operator, "consent.answer", params).await;
    assert_eq!(approve["reply"]["result"]["ok"], true, "{approve}");
    let settled = &approve["reply"]["result"]["elicitation"];
    assert_eq!(settled["answeredChoiceId"], card.approve);
    if let Some(envelope) = &envelope {
        assert_eq!(
            settled["secretUseAnswer"]["envelope_sha256"],
            format!(
                "{:x}",
                Sha256::digest(URL_SAFE_NO_PAD.decode(envelope).unwrap())
            )
        );
    }
    if card.features.contains(&FLEET) {
        assert!(settled.get("secretUseAnswer").is_none());
    }
    let rows = outbox(&f);
    assert_eq!(rows.len(), card.grants.len());
    assert!(rows.iter().all(|(_, _, state)| state == "unpublished"));
    let requester_get = capture(&f, &basal(), "consent.get", json!({"elicitation_id":id})).await;
    let containers = requester_get["reply"]["result"]
        .get("grant_containers")
        .map_or(&[][..], |v| v.as_array().unwrap().as_slice());
    assert_eq!(containers.len(), card.grants.len());
    for (index, (container, (_, grant))) in containers.iter().zip(&card.grants).enumerate() {
        assert_eq!(container["request_id"], grant.request_id);
        assert_eq!(container["grant_id"], grant.record.id);
        if let Some(list) = &sent_list {
            v2::list_signature::verify_container(
                &container["container_b64url"],
                &grant.entry()["grant"],
                list,
                &list_device,
            );
        } else {
            assert_container(&container["container_b64url"], grant, &signed[index].0);
        }
    }
    watch.unsubscribe();
    assert!(matches!(watch.outcome().await, HandlerOutcome::Streamed));

    let f = fixture_on(true, card.this_computer).await;
    let id = f.request(&basal(), body).await;
    let decline = capture(
        &f,
        operator,
        "consent.answer",
        answer_with(&id, "decline", None, &card.features),
    )
    .await;
    assert_eq!(decline["reply"]["result"]["ok"], true, "{decline}");
    if card.features.contains(&FLEET) {
        assert!(decline["reply"]["result"]["elicitation"]
            .get("secretUseAnswer")
            .is_none());
    }
    let declined = capture(&f, &basal(), "consent.get", json!({"elicitation_id":id})).await;
    assert_eq!(declined["reply"]["result"]["answered_choice_id"], "decline");
    assert!(declined["reply"]["result"]
        .get("grant_containers")
        .is_none());
    assert!(outbox(&f).is_empty());
    json!({
        "signer_public_keys_sec1_b64url": public_keys,
        "file":file, "get":get, "list_pending":list,
        "watch_pending":{"params":current,"items":[reread,changed]},
        "approve":approve, "requester_get":requester_get,
        "decline":{"answer":decline,"requester_get":declined},
    })
}

/// The requester's three reads after an approval with one list signature,
/// each with every container.
async fn requester_reads(grants: &[Prepared]) -> Value {
    let f = fixture(true).await;
    let id = f.request(&basal(), filing(grants)).await;
    let device = v2::list_signature::Device::p256(7);
    let digests: Vec<String> = grants
        .iter()
        .map(|grant| v2::list_signature::record_digest(&grant.entry()["grant"]))
        .collect();
    let mut params = answer(&id, "install", None);
    params["grantListSignature"] = device.sign_list(&digests);
    let approve = f
        .ok(&grant_card::phone(), "consent.answer", params.clone())
        .await;
    assert_eq!(approve["ok"], true, "{approve}");
    let get = capture(&f, &basal(), "consent.get", json!({"elicitation_id":id})).await;
    let awaited = capture(
        &f,
        &basal(),
        "consent.await",
        json!({"elicitation_id":id,"timeout_ms":0}),
    )
    .await;
    let answers = capture(&f, &basal(), "consent.answers", json!({"since":0})).await;
    let card_json = &get["reply"]["result"];
    assert_eq!(
        card_json["grant_containers"].as_array().unwrap().len(),
        grants.len()
    );
    for container in card_json["grant_containers"].as_array().unwrap() {
        let entry = grants
            .iter()
            .find(|grant| grant.record.id == container["grant_id"])
            .map(Prepared::entry)
            .unwrap();
        v2::list_signature::verify_container(
            &container["container_b64url"],
            &entry["grant"],
            &params["grantListSignature"],
            &device,
        );
    }
    assert_eq!(awaited["reply"]["result"], *card_json);
    assert_eq!(answers["reply"]["result"]["records"], json!([card_json]));
    json!({"consent.get":get,"consent.await":awaited,"consent.answers":answers})
}

fn refusal(reply: &Value, code: &str, message: &str) {
    assert_eq!(reply["reply"]["error"]["code"], code, "{reply}");
    assert!(
        reply["reply"]["error"]["message"]
            .as_str()
            .unwrap()
            .contains(message),
        "{reply}"
    );
}

async fn filing_refusals() -> Value {
    let key = Prepared::new(11, api_key());
    let other_version = Prepared::with(11, 11, vec![secret_row_for(LOCAL, 8)], "claustrum");
    let other_computer = Prepared::with(11, 11, vec![secret_row_for(PAIRED, 7)], "claustrum");
    let mut both = key.entry();
    // Any statement bytes: the entry is refused before they are read.
    both["statement_b64url"] = json!(URL_SAFE_NO_PAD.encode(b"{}"));
    let duplicate = Prepared::with(12, 11, vec![site_login()], "claustrum");
    let cases: [(&str, Value, bool, &str, &str); 5] = [
        (
            "holder-not-flow-identity",
            filing(&[other_version]),
            true,
            "elicitation_invalid_request",
            "flow_install.secrets[0].grant.payload_b64url.rows[0].holder: must be a flow holder equal to flow_identity",
        ),
        (
            "another-computer",
            filing(&[other_computer]),
            true,
            "elicitation_invalid_request",
            "flow_install.secrets[0].grant.payload_b64url.rows[0].holder.machine_id: must be this computer's Connected Devices machine id",
        ),
        (
            "statement-and-grant",
            card(&[both]),
            true,
            "elicitation_invalid_request",
            "flow_install.secrets[0]: an entry carries statement_b64url or grant, never both",
        ),
        (
            "duplicate-grant-ids",
            filing(&[key, duplicate]),
            true,
            "elicitation_invalid_request",
            "flow_install.secrets[1].grant.payload_b64url.grant_id: repeats the grant id of an earlier entry",
        ),
        (
            "connected-devices-unavailable",
            filing(&[Prepared::new(11, api_key())]),
            false,
            "consent_unavailable",
            "Connected Devices did not report this computer's machine id",
        ),
    ];
    let mut records = serde_json::Map::new();
    for (name, body, available, code, message) in cases {
        let f = fixture(available).await;
        let reply = capture(&f, &basal(), "consent.request", body).await;
        refusal(&reply, code, message);
        assert!(f.rows().iter().all(Vec::is_empty), "{name} stored a row");
        records.insert(name.into(), reply);
    }
    Value::Object(records)
}

fn secret_row_for(machine_id: &str, version: i64) -> RowInput {
    RowInput {
        holder: holder(machine_id, version),
        ..api_key()
    }
}

/// A reader without `flow-install-grants` never sees the card: list and watch
/// omit it, including its removal after pruning; get and answer refuse.
async fn old_reader(grants: &[Prepared]) -> Value {
    let f = fixture(true).await;
    let phone = grant_card::phone();
    let old = features(&OLD_FEATURES);
    let mut watch = Watch::open(&f.handler, &phone, old.clone());
    let reread = watch.next_value().await;
    let id = f.request(&basal(), filing(grants)).await;
    // A later install card without secrets proves the watch advanced past the
    // grant card without emitting it.
    let mut plain = card(&[]);
    plain["flow_install"] = json!({"flow":"weekly-digest"});
    plain["target"]["label"] = json!("weekly-digest");
    let later = capture(&f, &basal(), "consent.request", plain).await;
    let later_id = later["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let changed = watch.next_value().await;
    assert_eq!(changed["card"]["elicitationId"], later_id);
    watch.unsubscribe();
    assert!(matches!(watch.outcome().await, HandlerOutcome::Streamed));
    let list = capture(&f, &phone, "consent.list_pending", old.clone()).await;
    let records = list["reply"]["result"]["records"].as_array().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["elicitationId"], later_id);
    let get = capture(
        &f,
        &phone,
        "consent.get",
        json!({"elicitationId":id,"clientFeatures":OLD_FEATURES}),
    )
    .await;
    refusal(&get, "elicitation_not_found", "not found");
    let decline = capture(
        &f,
        &phone,
        "consent.answer",
        json!({"elicitationId":id,"choiceId":"decline","clientFeatures":OLD_FEATURES}),
    )
    .await;
    refusal(
        &decline,
        "elicitation_flow_install_grants_required",
        "flow-install-grants",
    );
    assert_eq!(f.stored_record(&id).state, cingulate_store::State::Pending);

    // Settle both cards, prune them, and replay the whole change log.
    for (card, list) in [(&id, &FEATURES[..]), (&later_id, &OLD_FEATURES[..])] {
        let reply = f
            .ok(
                &phone,
                "consent.answer",
                json!({"elicitationId":card,"choiceId":"decline","clientFeatures":list}),
            )
            .await;
        assert_eq!(reply["ok"], true);
    }
    f.clock.set((NOW as i64) + cingulate_store::RETENTION_MS);
    f.ok(&phone, "consent.list_pending", features(&FEATURES))
        .await;
    let replay_params =
        json!({"clientFeatures":OLD_FEATURES,"cursor":{"instance":INSTANCE,"version":0}});
    let mut replay = Watch::open(&f.handler, &phone, replay_params.clone());
    let removed = replay.next_value().await;
    assert_eq!(removed["type"], "removed");
    assert_eq!(removed["elicitation_id"], later_id);
    replay.quiet().await;
    replay.unsubscribe();
    assert!(matches!(replay.outcome().await, HandlerOutcome::Streamed));
    json!({
        "list_pending":list, "get":get, "answer":decline,
        "watch_pending":{"params":old,"items":[reread,changed],"later_filing":later},
        "watch_after_pruning":{"params":replay_params,"items":[removed]},
    })
}

fn operator_routes() -> [(&'static str, Stamp, u8, Option<&'static str>); 3] {
    [
        ("paired-phone", grant_card::phone(), 7, Some(PAIRED)),
        (
            "paired-desktop",
            grant_card::paired_desktop(),
            17,
            Some(PAIRED),
        ),
        ("local-desktop", grant_card::desktop(), 27, None),
    ]
}

/// Every card on the paired phone, the paired Desktop and the local Desktop.
async fn routes(card: &Card) -> serde_json::Map<String, Value> {
    let mut routes = serde_json::Map::new();
    for (route, operator, scalar, device) in operator_routes() {
        routes.insert(route.into(), served(card, &operator, scalar, device).await);
    }
    routes
}

async fn fleet_refusals(connect: &Card, mixed: &Card, source: &Value) -> Value {
    let f = fixture_on(true, connect.this_computer).await;
    let phone = grant_card::phone();
    let old = [SECRET, GRANTS, ENTRIES];
    let mut watch = Watch::open(&f.handler, &phone, features(&old));
    let reread = watch.next_value().await;
    assert_eq!(reread, json!({"type":"reread"}));
    let id = f.request(&basal(), connect.body.clone()).await;
    let mut envelopes = serde_json::Map::new();
    for (route, operator, _, device) in operator_routes() {
        let envelope = connect.envelope(device.unwrap_or(PAIRED)).unwrap();
        let mut choices = serde_json::Map::new();
        for choice in [connect.approve, "decline"] {
            let mut params = answer_with(&id, choice, None, &connect.features);
            params["envelope_b64url"] = json!(envelope);
            let reply = capture(&f, &operator, "consent.answer", params).await;
            refusal(&reply, "invalid_params", "envelope_b64url");
            choices.insert(choice.into(), reply);
        }
        envelopes.insert(route.into(), Value::Object(choices));
    }
    let list = capture(&f, &phone, "consent.list_pending", features(&old)).await;
    assert_eq!(list["reply"]["result"]["records"], json!([]));
    let revision = &list["reply"]["result"]["revision"];
    let opted_in = f
        .ok(
            &phone,
            "consent.list_pending",
            json!({
                "clientFeatures":connect.features, "if_revision":revision
            }),
        )
        .await;
    assert_eq!(opted_in["records"][0]["elicitationId"], id);
    let get = capture(
        &f,
        &phone,
        "consent.get",
        json!({"elicitationId":id,"clientFeatures":old}),
    )
    .await;
    refusal(&get, "elicitation_not_found", "not found");
    let answer = capture(
        &f,
        &phone,
        "consent.answer",
        answer_with(&id, connect.approve, None, &old),
    )
    .await;
    refusal(
        &answer,
        "elicitation_flow_install_fleet_statements_required",
        FLEET,
    );
    assert_eq!(f.stored_record(&id).state, cingulate_store::State::Pending);

    let mixed_fixture = fixture_on(true, mixed.this_computer).await;
    let mixed_id = mixed_fixture.request(&basal(), mixed.body.clone()).await;
    let missing = capture(
        &mixed_fixture,
        &grant_card::desktop(),
        "consent.answer",
        answer_with(&mixed_id, mixed.approve, None, &mixed.features),
    )
    .await;
    refusal(
        &missing,
        "elicitation_invalid_answer",
        "approve requires grantListSignature",
    );
    assert_eq!(
        mixed_fixture.stored_record(&mixed_id).state,
        cingulate_store::State::Pending
    );
    assert!(outbox(&mixed_fixture).is_empty());

    let home = fleet_statement(
        &connect_flow_samples::requests(source, "home-v1-registered-key-granted")[0]["reply"],
    );
    let mut home_with_grant = mixed.body.clone();
    home_with_grant["flow_install"]["secrets"][1] = home.clone();
    let grant_and_home =
        capture(&mixed_fixture, &basal(), "consent.request", home_with_grant).await;
    refusal(
        &grant_and_home,
        "elicitation_invalid_request",
        "flow_install.secrets[1].statement_b64url",
    );
    let mut mixed_versions = mixed.body.clone();
    mixed_versions["flow_install"]["secrets"]
        .as_array_mut()
        .unwrap()
        .push(home);
    let filing = capture(&mixed_fixture, &basal(), "consent.request", mixed_versions).await;
    refusal(
        &filing,
        "elicitation_invalid_request",
        "flow_install.secrets[2].statement_b64url",
    );

    // A visible card proves the watch passed the hidden filing without sending it.
    let mut plain = card(&[]);
    plain["flow_install"] = json!({"flow":"weekly-digest"});
    plain["target"]["label"] = json!("weekly-digest");
    let later = capture(&f, &basal(), "consent.request", plain).await;
    let later_id = later["reply"]["result"]["elicitation_id"].as_str().unwrap();
    let changed = watch.next_value().await;
    assert_eq!(changed["card"]["elicitationId"], later_id);
    watch.unsubscribe();
    assert!(matches!(watch.outcome().await, HandlerOutcome::Streamed));
    for card in [id.as_str(), later_id] {
        assert_eq!(
            f.ok(
                &phone,
                "consent.answer",
                answer_with(card, "decline", None, &mixed.features)
            )
            .await["ok"],
            true
        );
    }
    f.clock.set((NOW as i64) + cingulate_store::RETENTION_MS);
    f.ok(&phone, "consent.list_pending", features(&old)).await;
    let replay_params = json!({"clientFeatures":old,"cursor":{"instance":INSTANCE,"version":0}});
    let mut replay = Watch::open(&f.handler, &phone, replay_params.clone());
    let removed = replay.next_value().await;
    assert_eq!(removed["type"], "removed");
    assert_eq!(removed["elicitation_id"], later_id);
    replay.quiet().await;
    replay.unsubscribe();
    assert!(matches!(replay.outcome().await, HandlerOutcome::Streamed));

    json!({ "envelope":envelopes, "missing_grant_signatures":missing,
        "mixed_statement_versions":filing, "grant_with_home_statement":grant_and_home,
        "old_reader":{"list_pending":list,"get":get,"answer":answer,
            "watch_pending":{"params":features(&old),"items":[reread,changed],"later_filing":later},
            "watch_after_pruning":{"params":replay_params,"items":[removed]}}
    })
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let mut values = BTreeMap::new();
    for (name, grants) in cases() {
        // `two-keys` has its card case in flow-install-grants-v2.
        if name == "two-keys" {
            continue;
        }
        let routes = routes(&Card::synthetic(grants)).await;
        values.insert(
            format!("{name}.json"),
            json!({"case":name,"requester":"reserved:basal","routes":routes}),
        );
    }
    let source = connect_flow_samples::source(true);
    assert_eq!(source["at_ms"], NOW);
    values.insert("vault-declared.json".into(), json!({"case":"vault-declared","requester":"reserved:basal",
        "source":{"provider_snapshot":FLEET_CORPUS,"file":"cases.json","case":"mixed-flow-and-connection-batch"},
        "routes":routes(&vault_declared(&source, FLEET_LOCAL)).await}));
    let fleet = fleet_cases(&source, FLEET_LOCAL);
    for (name, case, card) in &fleet {
        // The mixed fleet card is filed and approved in flow-install-grants-v2's
        // `real-mixed-flow-and-connection.json`.
        if *name == "fleet-mixed-flow-and-connection-batch" {
            continue;
        }
        let routes = routes(card).await;
        values.insert(
            format!("{name}.json"),
            json!({"case":name,"requester":"reserved:basal",
            "source":{"provider_snapshot":FLEET_CORPUS,"file":"cases.json","case":case},
            "routes":routes}),
        );
    }
    values.insert(
        "fleet-refusals.json".into(),
        fleet_refusals(&fleet[0].2, &fleet[2].2, &source).await,
    );
    let [_, (_, two_keys), _] = cases();
    values.insert(
        "requester-reads.json".into(),
        requester_reads(&two_keys).await,
    );
    values.insert("old-reader.json".into(), old_reader(&two_keys).await);
    values.insert("filing-refusals.json".into(), filing_refusals().await);
    let mut files: BTreeMap<String, Vec<u8>> = values
        .into_iter()
        .map(|(name, value)| {
            let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
            bytes.push(b'\n');
            (name, bytes)
        })
        .collect();
    files.insert(
        "README.md".into(),
        fs::read(corpus(CORPUS).join("README.md")).unwrap(),
    );
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    files
}

/// Compare the generated files with the corpus, byte for byte, and the corpus
/// listing with the generated names, so a stray file also fails.
pub fn check(files: &BTreeMap<String, Vec<u8>>) {
    let root = corpus(CORPUS);
    let listed: Vec<String> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(listed, files.keys().cloned().collect::<Vec<_>>());
    for (name, bytes) in files {
        assert!(
            fs::read(root.join(name)).is_ok_and(|actual| actual == *bytes),
            "{CORPUS}/{name} differs from the handler's output"
        );
    }
}

#[cfg(test)]
#[tokio::test]
async fn pretag_connect_flow_still_replays_through_approvals() {
    const MACHINE: &str = "0000000000000000000000000000000a";
    let source = connect_flow_samples::source(false);
    routes(&vault_declared(&source, MACHINE)).await;
    let fleet = fleet_cases(&source, MACHINE);
    for (_, _, card) in &fleet {
        routes(card).await;
    }
    fleet_refusals(&fleet[0].2, &fleet[2].2, &source).await;
}

/// A key without a time limit next to one that ends early and takes the place
/// of another permission.
#[cfg(test)]
fn limited_install() -> [Prepared; 2] {
    let limited = GrantInput {
        grant_id: "0c".repeat(16),
        issuer: "claustrum".into(),
        decision: Decision::Use,
        rows: vec![site_login()],
        computers: vec![LOCAL.into()],
        expires_at_ms: Some(NOW as i64 + 1_000),
        replaces: vec!["0d".repeat(16)],
    };
    [
        Prepared::new(11, api_key()),
        Prepared::from_input(12, limited),
    ]
}

#[cfg(test)]
#[tokio::test]
async fn an_install_card_says_when_a_permission_ends_and_what_it_replaces() {
    let f = fixture(true).await;
    let id = f.request(&basal(), filing(&limited_install())).await;
    let mut params = features(&FEATURES);
    params["elicitationId"] = json!(id);
    let card = f.ok(&grant_card::phone(), "consent.get", params).await;
    let secrets = &card["flowInstall"]["secrets"];
    assert_eq!(secrets[1]["grant"]["expires_at_ms"], NOW + 1_000);
    assert_eq!(secrets[1]["grant"]["replaces"], json!(["0d".repeat(16)]));
    // A permission that lasts and replaces nothing keeps the shape it had.
    let mut members: Vec<_> = secrets[0]["grant"].as_object().unwrap().keys().collect();
    members.sort();
    assert_eq!(members, ["payload_b64url", "record_b64url", "rows"]);
}

#[cfg(test)]
#[tokio::test]
async fn an_install_is_refused_once_one_of_its_permissions_has_ended() {
    let f = fixture(true).await;
    let phone = grant_card::phone();
    let grants = limited_install();
    let id = f.request(&basal(), filing(&grants)).await;
    f.clock.set(NOW as i64 + 1_000);
    let device = v2::list_signature::Device::p256(7);
    let digests: Vec<String> = grants
        .iter()
        .map(|grant| v2::list_signature::record_digest(&grant.entry()["grant"]))
        .collect();
    let mut approval = answer(&id, "install", None);
    approval["grantListSignature"] = device.sign_list(&digests);
    let refused = f
        .call(&phone, "consent.answer", approval)
        .await
        .unwrap_err();
    refusal(
        &json!({"reply":{"error":refused}}),
        "elicitation_expired",
        "has ended",
    );
    assert!(outbox(&f).is_empty());

    // The filer still finds its open card, and gets no new one once it is closed.
    assert_eq!(f.request(&basal(), filing(&grants)).await, id);
    let declined = f
        .ok(&phone, "consent.answer", answer(&id, "decline", None))
        .await;
    assert_eq!(declined["ok"], true, "{declined}");
    let refused = f.call(&basal(), "consent.request", filing(&grants)).await;
    refusal(
        &json!({"reply":{"error":refused.unwrap_err()}}),
        "elicitation_invalid_request",
        "flow_install.secrets[1].grant.payload_b64url.expires_at_ms: has passed",
    );
}
