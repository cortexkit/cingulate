#![allow(dead_code)]

use std::sync::Arc;

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ck_cingulate::{PermissionsCallError, PermissionsCatalog, PermissionsRuntime, Stamp};
use cortexkit_fleet_records::fingerprint;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{
    secret_use::{
        body, decoded, encoded, filer, filer_with_scope, fixture, phone, production_phone, DEVICE,
        NOW,
    },
    support::{self, Fixture},
};

pub const ENVELOPE_CORPUS: &str = "secret-use-envelope-v1";
pub const FLEET_CORPUS: &str = "secret-use-fleet-statements-v1";
pub const FEATURE: &str = "secret-use-envelope";

pub fn machine_id() -> String {
    "22".repeat(16)
}

pub fn computer_fingerprint() -> String {
    "11".repeat(16)
}

pub fn unmatched_fingerprint() -> String {
    "33".repeat(16)
}

pub fn paired_fingerprint() -> String {
    "44".repeat(16)
}

pub fn member(fingerprint: &str) -> String {
    format!("fed-computer:{fingerprint}")
}

pub fn signature() -> String {
    let mut der = vec![0x30, 70];
    for byte in [0x80, 0x81] {
        der.extend([0x02, 33, 0]);
        der.extend([byte; 32]);
    }
    assert_eq!(der.len(), 72);
    URL_SAFE_NO_PAD.encode(der)
}

fn statement_body(statement: &Value) -> Value {
    json!({"kind":"secret_use","secret_use":{"items":[{
        "request_id":statement["request_id"],"statement_b64url":encoded(statement)
    }]}})
}

pub fn fleet_statement() -> Value {
    let original = body("approval");
    let mut statement = decoded(&original["secret_use"]["items"][0]["statement_b64url"]);
    statement["v"] = json!("ck-secret-use-statement/v4");
    statement["member_id"] = json!(member(&computer_fingerprint()));
    statement["mode"] = json!("fleet");
    statement["durations"] = json!(["once", "session"]);
    statement["use"] = json!({
        "rules":[{"host":"*.example.test","path_prefix":"/repos/a"}],
        "location":statement["use"]["location"].clone()
    });
    statement
}

pub fn fleet_body() -> Value {
    statement_body(&fleet_statement())
}

fn local_v1_statement(case_name: &str) -> Value {
    let pack: Value = serde_json::from_slice(include_bytes!(
        "../../../../test-vectors/secret-local-use-v1.2/vectors.json"
    ))
    .unwrap();
    let case = pack["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case"] == case_name)
        .unwrap();
    decoded(&case["statement"]["b64url"])
}

fn local_fleet_statement_for(case_name: &str) -> Value {
    let mut statement = local_v1_statement(case_name);
    statement["v"] = json!("ck-secret-local-use-statement/v2");
    statement["member_id"] = json!(member(&computer_fingerprint()));
    statement["mode"] = json!("fleet");
    statement
}

pub fn local_fleet_statement() -> Value {
    local_fleet_statement_for("sudo_password-local")
}

pub fn local_ssh_fleet_statement() -> Value {
    let mut statement = local_fleet_statement_for("ssh_sign-local");
    statement["agent_id"] = json!("agent-A");
    statement["durations"] = json!(["once"]);
    statement
}

pub fn local_fleet_body() -> Value {
    statement_body(&local_fleet_statement())
}

pub fn envelope(body: &Value, duration: &str) -> String {
    let first = decoded(&body["secret_use"]["items"][0]["statement_b64url"]);
    let fleet = first["mode"] == "fleet";
    let items: Vec<_> = body["secret_use"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            let statement = URL_SAFE_NO_PAD
                .decode(item["statement_b64url"].as_str().unwrap())
                .unwrap();
            json!({
                "request_id":item["request_id"],
                "statement_sha256":format!("{:x}",Sha256::digest(statement))
            })
        })
        .collect();
    encoded(&json!({
        "v":"ck-secret-use-envelope/v1",
        "items":items,
        "decision":"allow",
        "duration":duration,
        "grant_expires_at_ms":if fleet { NOW + match duration { "once" => 600_000, "hour" => 3_600_000, "session" => 86_400_000, _ => 0 } } else { 0 },
        "device_fingerprint":if fleet { fingerprint(consent_key().verifying_key().to_encoded_point(false).as_bytes()) } else { DEVICE.to_owned() },
        "issued_at_ms":NOW
    }))
    .as_str()
    .unwrap()
    .to_owned()
}

pub fn answer(id: &str, body: &Value, signed: bool) -> Value {
    answer_for_duration(id, body, "once", signed)
}

fn consent_key() -> SigningKey {
    SigningKey::from_slice(&[7; 32]).unwrap()
}

pub fn fleet_signature(envelope: &Value) -> Value {
    let bytes = URL_SAFE_NO_PAD.decode(envelope.as_str().unwrap()).unwrap();
    let signature: Signature = consent_key().sign(&bytes);
    json!(URL_SAFE_NO_PAD.encode(signature.to_der()))
}

pub fn answer_for_duration(id: &str, body: &Value, duration: &str, signed: bool) -> Value {
    let mut params = json!({
        "elicitationId":id,
        "choiceId":"allow",
        "clientFeatures":["secret-use-approval"],
        "envelope_b64url":envelope(body, duration)
    });
    if signed {
        params["clientFeatures"] = json!(["secret-use-approval", FEATURE]);
        let statement = decoded(&body["secret_use"]["items"][0]["statement_b64url"]);
        params["signature_b64url"] = if statement["mode"] == "fleet" {
            fleet_signature(&params["envelope_b64url"])
        } else {
            json!(signature())
        };
    }
    params
}

pub async fn named_fixture() -> Fixture {
    let f = fixture().await;
    f.handler.set_permissions_runtime(Arc::new(ComputerNames));
    f
}

struct ComputerNames;

#[async_trait]
impl PermissionsRuntime for ComputerNames {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        panic!("secret-use rendering should not query the daemon catalog")
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        // An answer also asks for the device's name. This set is older than that.
        if method == "callosum.device_names" {
            return Err(PermissionsCallError::Refused("unknown_method".into()));
        }
        assert_eq!(module, "callosum");
        assert_eq!(method, "callosum.computers_read");
        // The paired computer's machine ID is also the fingerprint of an
        // unlisted member. That member must not resolve to the paired computer.
        let paired = json!({
            "machine_id":unmatched_fingerprint(),"fingerprint":paired_fingerprint(),"name":"Guest computer"
        });
        let computers = if let Some(requested) = params.get("machine_ids") {
            if requested
                .as_array()
                .unwrap()
                .contains(&paired["machine_id"])
            {
                vec![paired]
            } else {
                vec![]
            }
        } else {
            assert_eq!(params, json!({}));
            vec![paired]
        };
        Ok(json!({
            "self":{"machine_id":machine_id(),"fingerprint":computer_fingerprint(),"name":"Study computer"},
            "computers":computers
        }))
    }
}

pub async fn capture(f: &Fixture, stamp: &Stamp, method: &str, params: Value) -> Value {
    let reply = match f.call(stamp, method, params.clone()).await {
        Ok(result) => json!({"result":support::historical_reply(result)}),
        Err(error) => json!({"error":error}),
    };
    json!({"method":method,"params":params,"reply":reply})
}

pub fn requester() -> Stamp {
    filer("aft", Some("agent-A"))
}

pub fn operator() -> Stamp {
    phone(DEVICE)
}

fn pretty(value: &Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec_pretty(value).unwrap();
    bytes.push(b'\n');
    bytes
}

fn insert(files: &mut std::collections::BTreeMap<String, Vec<u8>>, name: &str, value: &Value) {
    files.insert(name.into(), pretty(value));
}

async fn envelope_refusal(case: &str, params: impl FnOnce(&str, &Value) -> Value) -> Value {
    let f = fixture().await;
    let sender = requester();
    let original = body("approval");
    let mut filing = original.clone();
    if case == "statement-mismatch" {
        let mut statement = decoded(&filing["secret_use"]["items"][0]["statement_b64url"]);
        statement["secret"]["name"] = json!("another-key");
        filing["secret_use"]["items"][0]["statement_b64url"] = encoded(&statement);
    }
    let id = f.request(&sender, filing.clone()).await;
    let answer = capture(&f, &operator(), "consent.answer", params(&id, &original)).await;
    assert_eq!(
        answer["reply"]["error"]["code"], "elicitation_invalid_answer",
        "{case}: {answer}"
    );
    assert_eq!(
        f.stored_record(&id).state,
        cingulate_store::State::Pending,
        "{case}"
    );
    json!({"case":case,"filing":filing,"answer":answer})
}

pub async fn fleet_answer_refusals() -> Value {
    // File only durations the fleet statement rule accepts. Hour and permanent
    // envelopes remain invalid answers even when they name this filed card.
    let filing = vault_filing(&fleet_statement());
    let f = fixture().await;
    let id = f.request(&vault(), filing.clone()).await;
    let mut cases = vec![];
    for (name, duration, field, value, message) in [
        (
            "pairing-fingerprint",
            "once",
            "device_fingerprint",
            json!(DEVICE),
            "device_fingerprint",
        ),
        (
            "uppercase-fingerprint",
            "once",
            "device_fingerprint",
            json!("AB".repeat(32)),
            "device_fingerprint",
        ),
        (
            "once-expiry",
            "once",
            "grant_expires_at_ms",
            json!(0),
            "grant_expires_at_ms",
        ),
        (
            "session-expiry",
            "session",
            "grant_expires_at_ms",
            json!(NOW + 86_400_001),
            "grant_expires_at_ms",
        ),
        (
            "hour",
            "hour",
            "grant_expires_at_ms",
            json!(NOW + 3_600_000),
            // This statement doesn't offer an hour.
            "statement or envelope",
        ),
        (
            "permanent",
            "permanent",
            "grant_expires_at_ms",
            json!(0),
            "duration",
        ),
    ] {
        let mut params = answer_for_duration(&id, &filing, duration, true);
        let mut envelope = decoded(&params["envelope_b64url"]);
        envelope[field] = value;
        params["envelope_b64url"] = encoded(&envelope);
        params["signature_b64url"] = fleet_signature(&params["envelope_b64url"]);
        let answer = capture(&f, &operator(), "consent.answer", params).await;
        let error = &answer["reply"]["error"];
        assert_eq!(
            error["code"], "elicitation_invalid_answer",
            "{name}: {error}"
        );
        assert!(
            error["message"].as_str().unwrap().contains(message),
            "{name}: {error}"
        );
        assert_eq!(f.stored_record(&id).state, cingulate_store::State::Pending);
        cases.push(json!({"case":name,"answer":answer}));
    }
    json!({"filing":filing,"cases":cases})
}

pub async fn generate_envelope() -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut files = std::collections::BTreeMap::new();
    let f = vault_fixture().await;
    let sender = vault();
    let filing = vault_filing(&fleet_statement());
    let filed = capture(&f, &sender, "consent.request", filing.clone()).await;
    let id = filed["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    insert(&mut files, "filing.json", &filed);
    let params = answer(&id, &filing, true);
    insert(
        &mut files,
        "accepted-answer.json",
        &capture(&f, &operator(), "consent.answer", params.clone()).await,
    );
    for (name, method, read) in [
        (
            "requester-get.json",
            "consent.get",
            json!({"elicitation_id":id}),
        ),
        (
            "requester-await.json",
            "consent.await",
            json!({"elicitation_id":id,"timeout_ms":0}),
        ),
        (
            "requester-answers.json",
            "consent.answers",
            json!({"since":0}),
        ),
    ] {
        let recorded = capture(&f, &sender, method, read).await;
        let reply = &recorded["reply"]["result"];
        let record = if method == "consent.answers" {
            &reply["records"][0]
        } else {
            reply
        };
        assert_eq!(
            record["secret_use_envelope_b64url"],
            params["envelope_b64url"]
        );
        assert_eq!(
            record["secret_use_signature_b64url"],
            params["signature_b64url"]
        );
        insert(&mut files, name, &recorded);
    }

    let legacy = fixture().await;
    let sender = requester();
    let filing = body("approval");
    let id = legacy.request(&sender, filing.clone()).await;
    insert(
        &mut files,
        "legacy-envelope-only-answer.json",
        &capture(
            &legacy,
            &operator(),
            "consent.answer",
            answer(&id, &filing, false),
        )
        .await,
    );

    for case in [
        "wrong-digest",
        "statement-mismatch",
        "oversize-envelope",
        "oversize-signature",
        "malformed-signature",
        "signature-without-envelope",
    ] {
        let recorded = envelope_refusal(case, |id, original| {
            let mut params = answer(id, original, true);
            match case {
                "wrong-digest" => {
                    let mut envelope = decoded(&params["envelope_b64url"]);
                    envelope["items"][0]["statement_sha256"] = json!("0".repeat(64));
                    params["envelope_b64url"] = encoded(&envelope);
                }
                "oversize-envelope" => {
                    params["envelope_b64url"] = json!(URL_SAFE_NO_PAD.encode([0u8; 16_385]));
                }
                "oversize-signature" => {
                    params["signature_b64url"] = json!(URL_SAFE_NO_PAD.encode([0u8; 73]));
                }
                "malformed-signature" => {
                    params["signature_b64url"] = json!(URL_SAFE_NO_PAD.encode([0u8; 8]));
                }
                "signature-without-envelope" => {
                    params.as_object_mut().unwrap().remove("envelope_b64url");
                }
                _ => {}
            }
            params
        })
        .await;
        insert(&mut files, &format!("refused-{case}.json"), &recorded);
    }

    let f = fixture().await;
    let sender = requester();
    let filing = body("approval");
    let id = f.request(&sender, filing.clone()).await;
    let mut params = answer(&id, &filing, true);
    params["clientFeatures"] = json!(["secret-use-approval"]);
    let refused = capture(&f, &operator(), "consent.answer", params).await;
    assert_eq!(
        refused["reply"]["error"]["code"],
        "elicitation_secret_use_envelope_required"
    );
    insert(&mut files, "older-reader-signed-answer.json", &refused);
    insert(
        &mut files,
        "fleet-answer-refusals.json",
        &fleet_answer_refusals().await,
    );
    files
}

pub fn statement_filing(statement: &Value) -> Value {
    json!({"kind":"secret_use","secret_use":{"items":[{
        "request_id":statement["request_id"],"statement_b64url":encoded(statement)
    }]}})
}

fn fleet_refusal_values(statement: &Value) -> Vec<(&'static str, Value)> {
    let mut missing_mode = statement.clone();
    missing_mode.as_object_mut().unwrap().remove("mode");
    let mut asking = statement.clone();
    asking["asking_member_id"] = json!(member(&"44".repeat(16)));
    let mut bad_member = statement.clone();
    bad_member["member_id"] = json!("not-a-computer");
    let mut values = vec![
        ("missing-mode", missing_mode),
        ("asking-member-present", asking),
        ("bad-member-id", bad_member),
    ];
    let duration = if statement["v"] == "ck-secret-use-statement/v4" {
        Some(("permanent-duration", "permanent"))
    } else if statement["program"] == "ssh" {
        Some(("hour-duration", "hour"))
    } else {
        None
    };
    if let Some((case, duration)) = duration {
        let mut refused = statement.clone();
        let mut durations = statement["durations"].as_array().unwrap().clone();
        durations.push(json!(duration));
        refused["durations"] = json!(durations);
        values.push((case, refused));
    }
    values
}

/// A v4 statement carrying the `use` that a v2 statement would carry for the same
/// saved secret: the vault builds `use` the same way for every version, so a
/// single-destination API key or a single login origin keeps the flat form.
fn flat_fleet_statement(kind: &str, flat_use: Value) -> Value {
    let mut statement = fleet_statement();
    statement["secret"]["kind"] = json!(kind);
    statement["use"] = flat_use;
    statement
}

pub fn flat_fleet_statements() -> [(&'static str, Value, &'static str); 3] {
    [
        (
            "v4-flat-host",
            flat_fleet_statement(
                "agent_api_key",
                json!({"host":"api.example.test","path_prefix":"","location":"authorization_bearer"}),
            ),
            "session",
        ),
        (
            "v4-flat-prefix",
            flat_fleet_statement(
                "agent_api_key",
                json!({"host":"api.example.test","path_prefix":"/repos/a","location":"header:X-Api-Key"}),
            ),
            "once",
        ),
        (
            "v4-flat-login",
            flat_fleet_statement("site_login", json!({"origin":"https://login.example.test"})),
            "once",
        ),
    ]
}

/// Flat-`use` v4 filings, reads and signed answers, plus the flat shapes v4
/// still refuses: a form that does not match the secret kind, and a wildcard
/// in a flat host.
async fn flat_fleet_samples(files: &mut std::collections::BTreeMap<String, Vec<u8>>) {
    for (prefix, statement, duration) in flat_fleet_statements() {
        let f = vault_fixture().await;
        let sender = vault();
        let filing = vault_filing(&statement);
        let filed = capture(&f, &sender, "consent.request", filing.clone()).await;
        let id = filed["reply"]["result"]["elicitation_id"]
            .as_str()
            .unwrap_or_else(|| panic!("{prefix}: {filed}"))
            .to_owned();
        insert(files, &format!("{prefix}-filing.json"), &filed);
        let get = capture(
            &f,
            &operator(),
            "consent.get",
            json!({"elicitationId":id,"clientFeatures":["secret-use-approval",FEATURE]}),
        )
        .await;
        assert_eq!(
            get["reply"]["result"]["secretUse"]["computer"]["name"], "Study computer",
            "{prefix}: {get}"
        );
        insert(files, &format!("{prefix}-get.json"), &get);
        let params = answer_for_duration(&id, &filing, duration, true);
        let answered = capture(&f, &operator(), "consent.answer", params.clone()).await;
        assert_eq!(
            answered["reply"]["result"]["ok"], true,
            "{prefix}: {answered}"
        );
        let read = capture(&f, &sender, "consent.get", json!({"elicitation_id":id})).await;
        assert_eq!(
            read["reply"]["result"]["secret_use_envelope_b64url"],
            params["envelope_b64url"]
        );
        assert_eq!(
            read["reply"]["result"]["secret_use_signature_b64url"],
            params["signature_b64url"]
        );
        insert(files, &format!("{prefix}-answer.json"), &answered);
        insert(files, &format!("{prefix}-requester-get.json"), &read);
    }

    let [(_, host, _), _, (_, login, _)] = flat_fleet_statements();
    let mut login_kind_api_key = host.clone();
    login_kind_api_key["secret"]["kind"] = json!("site_login");
    let mut api_key_kind_login = login.clone();
    api_key_kind_login["secret"]["kind"] = json!("agent_api_key");
    let mut wildcard_host = host;
    wildcard_host["use"]["host"] = json!("*.example.test");
    let mut refusals = Vec::new();
    for (case, refused) in [
        ("flat-api-key-for-a-login", login_kind_api_key),
        ("flat-login-for-an-api-key", api_key_kind_login),
        ("flat-wildcard-host", wildcard_host),
    ] {
        let f = fixture().await;
        let recorded = capture(
            &f,
            &requester(),
            "consent.request",
            statement_filing(&refused),
        )
        .await;
        assert_eq!(
            recorded["reply"]["error"]["code"], "elicitation_invalid_request",
            "{case}: {recorded}"
        );
        assert!(f.rows()[0].is_empty());
        refusals.push(json!({"case":case,"statement":refused,"request":recorded}));
    }
    insert(
        files,
        "v4-flat-filing-refusals.json",
        &json!({"cases":refusals}),
    );
}

/// The vault's route, which files fleet `secret_use` cards in fleet mode.
pub fn vault() -> Stamp {
    Stamp::from_bind(
        &subc_client_rs::RouteBindRequest::new(
            subc_client_rs::RouteHandle::detached(1, 1),
            subc_protocol::RouteTarget::ManagementSurface {
                module_id: "cingulate".into(),
            },
            subc_protocol::BindIdentity::new("claustrum", "ignored"),
        )
        .with_principal(subc_protocol::Principal::Reserved {
            module_id: "claustrum".into(),
        }),
    )
}

/// The agent named in the statements, as the agent registry knows it.
pub const AGENT_NAME: &str = "Cedar";
/// The worker's title, as Agent Coordination describes it.
pub const WORKER_TITLE: &str = "Review the release notes";

struct NamedAgent;

#[async_trait]
impl ck_cingulate::Resolver for NamedAgent {
    async fn resolve(&self, agent: &str) -> Result<Option<ck_cingulate::ResolvedAgent>, String> {
        Ok((agent == "agent-A").then(|| ck_cingulate::ResolvedAgent {
            name: Some(AGENT_NAME.into()),
            retired: false,
        }))
    }
}

/// Connected Devices computer names plus Agent Coordination's worker titles.
struct VaultLookups;

#[async_trait]
impl PermissionsRuntime for VaultLookups {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        panic!("secret-use rendering should not query the daemon catalog")
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        if (module, method) == ("prefrontal", "worker.describe") {
            assert_eq!(params, json!({"scope_ref":"W1"}));
            return Ok(json!({"title":WORKER_TITLE,"ended":false}));
        }
        ComputerNames.call(module, method, params).await
    }
}

/// A store whose resolver names the agent and whose runtime answers computer
/// names and worker titles, as on a vault computer.
pub async fn vault_fixture() -> Fixture {
    let f =
        Fixture::open_with_resolver(None, cingulate_store::CHANGE_LOG_ROWS, Arc::new(NamedAgent))
            .await;
    f.clock.set(NOW);
    f.handler.set_permissions_runtime(Arc::new(VaultLookups));
    f
}

/// A worker's fleet statement, as the vault issues it for a worker of `agent-A`.
pub fn vault_worker_statement() -> Value {
    let [(_, mut statement, _), _, _] = flat_fleet_statements();
    statement["scope"]["kind"] = json!("worker");
    statement["scope"]["ref"] = json!("W1");
    statement
}

/// The vault's filing: its statement plus its request id as `dedup_key`.
pub fn vault_filing(statement: &Value) -> Value {
    let mut filing = statement_filing(statement);
    filing["dedup_key"] = statement["request_id"].clone();
    filing
}

/// A vault-filed worker card: the filing, the operator's read naming the agent,
/// a resend that returns the same card, and the refusals that keep the route
/// fleet-only and `dedup_key` vault-only.
async fn vault_filed_samples(files: &mut std::collections::BTreeMap<String, Vec<u8>>) {
    let f = vault_fixture().await;
    let statement = vault_worker_statement();
    let filing = vault_filing(&statement);
    let filed = capture(&f, &vault(), "consent.request", filing.clone()).await;
    let id = filed["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("vault filing: {filed}"))
        .to_owned();
    insert(files, "vault-worker-filing.json", &filed);
    let get = capture(
        &f,
        &operator(),
        "consent.get",
        json!({"elicitationId":id,"clientFeatures":["secret-use-approval",FEATURE]}),
    )
    .await;
    let card = &get["reply"]["result"];
    assert_eq!(card["requesterLabel"], "reserved:claustrum", "{get}");
    assert_eq!(card["subject"]["label"], AGENT_NAME, "{get}");
    assert_eq!(card["subject"]["agentId"], "agent-A", "{get}");
    assert_eq!(card["subject"]["viaWorker"], true, "{get}");
    assert_eq!(card["subject"]["workerTitle"], WORKER_TITLE, "{get}");
    insert(files, "vault-worker-get.json", &get);
    let resend = capture(&f, &vault(), "consent.request", filing).await;
    assert_eq!(
        resend["reply"]["result"]["elicitation_id"], id,
        "a resend returns the pending card: {resend}"
    );
    insert(files, "vault-worker-resend.json", &resend);

    let mut forwarded = statement.clone();
    forwarded["v"] = json!("ck-secret-use-statement/v1");
    forwarded.as_object_mut().unwrap().remove("mode");
    let mut refusals = Vec::new();
    for (case, stamp, body, code) in [
        (
            "forwarded-statement-from-the-vault",
            vault(),
            vault_filing(&forwarded),
            "elicitation_requester_refused",
        ),
        (
            "dedup-key-from-aft",
            filer_with_scope(
                "aft",
                subc_protocol::scope::ScopeKind::Worker,
                subc_protocol::scope::ScopeAttributes::new()
                    .with_on_behalf_of_agent(Some("agent-A".into())),
            ),
            vault_filing(&statement),
            "elicitation_invalid_request",
        ),
    ] {
        let f = vault_fixture().await;
        let recorded = capture(&f, &stamp, "consent.request", body).await;
        assert_eq!(
            recorded["reply"]["error"]["code"], code,
            "{case}: {recorded}"
        );
        assert!(f.rows()[0].is_empty(), "{case}");
        refusals.push(json!({"case":case,"request":recorded}));
    }
    insert(
        files,
        "vault-filing-refusals.json",
        &json!({"cases":refusals}),
    );
}

pub async fn generate_fleet() -> std::collections::BTreeMap<String, Vec<u8>> {
    // Every test of a program reads the same samples, so they are recorded once.
    static ONCE: tokio::sync::OnceCell<std::collections::BTreeMap<String, Vec<u8>>> =
        tokio::sync::OnceCell::const_new();
    ONCE.get_or_init(record_fleet).await.clone()
}

async fn record_fleet() -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut files = std::collections::BTreeMap::new();
    for (prefix, statement) in [
        ("v4", fleet_statement()),
        ("local-v2", local_fleet_statement()),
        ("local-v2-ssh", local_ssh_fleet_statement()),
    ] {
        let f = vault_fixture().await;
        let sender = vault();
        let filing = vault_filing(&statement);
        let filed = capture(&f, &sender, "consent.request", filing.clone()).await;
        let id = filed["reply"]["result"]["elicitation_id"]
            .as_str()
            .unwrap()
            .to_owned();
        insert(&mut files, &format!("{prefix}-filing.json"), &filed);
        let get = capture(
            &f,
            &operator(),
            "consent.get",
            json!({"elicitationId":id,"clientFeatures":["secret-use-approval",FEATURE]}),
        )
        .await;
        assert_eq!(
            get["reply"]["result"]["secretUse"]["computer"]["name"],
            "Study computer"
        );
        insert(&mut files, &format!("{prefix}-get.json"), &get);
        let duration = if prefix == "v4" { "session" } else { "once" };
        let params = answer_for_duration(&id, &filing, duration, true);
        let signed_envelope = decoded(&params["envelope_b64url"]);
        assert_eq!(signed_envelope["duration"], duration);
        assert_eq!(
            signed_envelope["device_fingerprint"]
                .as_str()
                .unwrap()
                .len(),
            64
        );
        if prefix == "local-v2-ssh" {
            assert_eq!(
                signed_envelope["grant_expires_at_ms"],
                signed_envelope["issued_at_ms"].as_i64().unwrap() + 600_000
            );
        }
        let answered = capture(&f, &operator(), "consent.answer", params.clone()).await;
        assert_eq!(
            answered["reply"]["result"]["ok"], true,
            "{prefix}: {answered}"
        );
        let read = capture(&f, &sender, "consent.get", json!({"elicitation_id":id})).await;
        assert_eq!(
            read["reply"]["result"]["secret_use_envelope_b64url"],
            params["envelope_b64url"]
        );
        assert_eq!(
            read["reply"]["result"]["secret_use_signature_b64url"],
            params["signature_b64url"]
        );
        insert(&mut files, &format!("{prefix}-answer.json"), &answered);
        insert(&mut files, &format!("{prefix}-requester-get.json"), &read);

        let mut refusals = Vec::new();
        for (case, refused) in fleet_refusal_values(&statement) {
            let f = fixture().await;
            let filing = statement_filing(&refused);
            let recorded = capture(&f, &requester(), "consent.request", filing).await;
            assert_eq!(
                recorded["reply"]["error"]["code"], "elicitation_invalid_request",
                "{prefix}/{case}: {recorded}"
            );
            assert!(f.rows()[0].is_empty());
            refusals.push(json!({"case":case,"statement":refused,"request":recorded}));
        }
        insert(
            &mut files,
            &format!("{prefix}-filing-refusals.json"),
            &json!({"cases":refusals}),
        );
    }

    unmatched_member_sample(&mut files).await;
    flat_fleet_samples(&mut files).await;
    local_ssh_duration_refusals(&mut files).await;
    vault_filed_samples(&mut files).await;
    null_agent_samples(&mut files).await;
    unsigned_fleet_answer_samples(&mut files).await;
    local_desktop_samples(&mut files).await;
    local_desktop_ended_samples(&mut files).await;
    paired_v4_answer_samples(&mut files).await;
    non_vault_filing_refusal_samples(&mut files).await;

    let f = vault_fixture().await;
    let filing = vault_filing(&fleet_statement());
    let id = f.request(&vault(), filing.clone()).await;
    let list = capture(
        &f,
        &operator(),
        "consent.list_pending",
        json!({"clientFeatures":["secret-use-approval"]}),
    )
    .await;
    assert_eq!(list["reply"]["result"]["records"], json!([]));
    insert(&mut files, "older-reader-list.json", &list);
    let get = capture(
        &f,
        &operator(),
        "consent.get",
        json!({"elicitationId":id,"clientFeatures":["secret-use-approval"]}),
    )
    .await;
    assert_eq!(get["reply"]["error"]["code"], "elicitation_not_found");
    insert(&mut files, "older-reader-get.json", &get);
    let mut params = answer(&id, &filing, true);
    params["clientFeatures"] = json!(["secret-use-approval"]);
    let refused = capture(&f, &operator(), "consent.answer", params).await;
    assert_eq!(
        refused["reply"]["error"]["code"],
        "elicitation_secret_use_envelope_required"
    );
    assert_eq!(f.stored_record(&id).state, cingulate_store::State::Pending);
    insert(&mut files, "older-reader-answer.json", &refused);
    files
}

async fn unmatched_member_sample(files: &mut std::collections::BTreeMap<String, Vec<u8>>) {
    let f = vault_fixture().await;
    let mut statement = local_fleet_statement();
    statement["member_id"] = json!(member(&unmatched_fingerprint()));
    let id = f.request(&vault(), vault_filing(&statement)).await;
    let get = capture(
        &f,
        &operator(),
        "consent.get",
        json!({"elicitationId":id,"clientFeatures":["secret-use-approval",FEATURE]}),
    )
    .await;
    assert_eq!(
        get["reply"]["result"]["secretUse"]["computer"],
        json!({
            "member_id":statement["member_id"],"short_id":"33333333",
            "name":"Unknown computer ‹33333333›","name_source":"unknown","clash":false
        }),
    );
    insert(files, "unmatched-member-get.json", &get);
}

async fn local_ssh_duration_refusals(files: &mut std::collections::BTreeMap<String, Vec<u8>>) {
    let mut cases = Vec::new();
    for (name, durations) in [
        ("once-and-session", json!(["once", "session"])),
        ("session-only", json!(["session"])),
    ] {
        let f = vault_fixture().await;
        let mut statement = local_ssh_fleet_statement();
        statement["durations"] = durations;
        let recorded = capture(&f, &vault(), "consent.request", vault_filing(&statement)).await;
        assert_eq!(
            recorded["reply"]["error"]["code"],
            "elicitation_invalid_request"
        );
        assert!(f.rows()[0].is_empty());
        cases.push(json!({"case":name,"statement":statement,"request":recorded}));
    }
    insert(
        files,
        "local-v2-ssh-fleet-durations-refusal.json",
        &json!({"cases":cases}),
    );
}

fn assert_null_agent_card(card: &Value) {
    assert_eq!(card["subject"]["label"], "Credential Vault", "{card}");
    assert!(card["subject"].get("agentId").is_none(), "{card}");
    for item in card["secretUse"]["items"].as_array().unwrap() {
        let statement = decoded(&item["statement_b64url"]);
        assert_eq!(statement.get("agent_id"), Some(&Value::Null), "{statement}");
    }
}

async fn null_agent_samples(files: &mut std::collections::BTreeMap<String, Vec<u8>>) {
    for (prefix, mut statement, duration, local) in [
        ("null-agent-v4", fleet_statement(), "once", false),
        (
            "null-agent-local-v2-sudo",
            local_fleet_statement(),
            "once",
            true,
        ),
        (
            "null-agent-local-v2-ssh",
            local_ssh_fleet_statement(),
            "once",
            false,
        ),
    ] {
        statement["agent_id"] = Value::Null;
        let f = vault_fixture().await;
        let filing = vault_filing(&statement);
        let filed = capture(&f, &vault(), "consent.request", filing.clone()).await;
        let id = filed["reply"]["result"]["elicitation_id"]
            .as_str()
            .unwrap()
            .to_owned();
        insert(files, &format!("{prefix}-filing.json"), &filed);
        let get = capture(
            &f,
            &operator(),
            "consent.get",
            json!({
                "elicitationId":id,"clientFeatures":["secret-use-approval",FEATURE]
            }),
        )
        .await;
        assert_null_agent_card(&get["reply"]["result"]);
        insert(files, &format!("{prefix}-get.json"), &get);
        let params = if local {
            json!({"elicitationId":id,"choiceId":"allow","clientFeatures":["secret-use-approval",FEATURE]})
        } else {
            answer_for_duration(&id, &filing, duration, true)
        };
        let answering_operator = if local {
            local_desktop()
        } else {
            production_phone(DEVICE)
        };
        let answered = capture(&f, &answering_operator, "consent.answer", params.clone()).await;
        assert_eq!(answered["reply"]["result"]["ok"], true, "{answered}");
        assert_null_agent_card(&answered["reply"]["result"]["elicitation"]);
        insert(files, &format!("{prefix}-allow.json"), &answered);
        let read = capture(&f, &vault(), "consent.get", json!({"elicitation_id":id})).await;
        let result = &read["reply"]["result"];
        assert_eq!(result["answered_choice_id"], "allow", "{read}");
        if local {
            assert!(result.get("secret_use_envelope_b64url").is_none(), "{read}");
        } else {
            assert_eq!(decoded(&params["envelope_b64url"])["duration"], duration);
            assert_eq!(
                result["secret_use_envelope_b64url"],
                params["envelope_b64url"]
            );
            assert_eq!(
                result["secret_use_signature_b64url"],
                params["signature_b64url"]
            );
        }
        insert(files, &format!("{prefix}-requester-get.json"), &read);

        if prefix == "null-agent-v4" {
            let id = f
                .request(&vault(), vault_filing(&second_request(&statement)))
                .await;
            let declined = capture(&f, &local_desktop(), "consent.answer", json!({
                "elicitationId":id,"choiceId":"decline","clientFeatures":["secret-use-approval",FEATURE]
            })).await;
            assert_eq!(declined["reply"]["result"]["ok"], true, "{declined}");
            assert_null_agent_card(&declined["reply"]["result"]["elicitation"]);
            insert(files, "null-agent-v4-decline.json", &declined);
        }
    }

    let f = vault_fixture().await;
    let mut statement = fleet_statement();
    statement["agent_id"] = Value::Null;
    let mut filing = vault_filing(&statement);
    let named = second_request(&fleet_statement());
    filing["secret_use"]["items"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "request_id":named["request_id"], "statement_b64url":encoded(&named)
        }));
    let refused = capture(&f, &vault(), "consent.request", filing).await;
    assert_eq!(
        refused["reply"]["error"]["code"], "elicitation_invalid_request",
        "{refused}"
    );
    assert!(f.rows()[0].is_empty(), "{refused}");
    insert(files, "null-agent-mixed-filing-refusal.json", &refused);
}

/// A fleet v4 `allow` that carries the envelope but no signature. The filing
/// vault grants nothing without a verified device signature, so Approvals
/// refuses the answer and the card stays pending for a signed retry.
async fn unsigned_fleet_answer_samples(files: &mut std::collections::BTreeMap<String, Vec<u8>>) {
    let f = vault_fixture().await;
    let filing = vault_filing(&fleet_statement());
    let id = f.request(&vault(), filing.clone()).await;
    let mut params = answer_for_duration(&id, &filing, "session", true);
    params.as_object_mut().unwrap().remove("signature_b64url");
    let refused = capture(&f, &operator(), "consent.answer", params).await;
    let error = &refused["reply"]["error"];
    assert_eq!(error["code"], "elicitation_invalid_answer", "{refused}");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("a fleet secret-use answer requires signature_b64url"),
        "{refused}"
    );
    assert_eq!(f.stored_record(&id).state, cingulate_store::State::Pending);
    insert(files, "v4-unsigned-answer.json", &refused);
    let get = capture(
        &f,
        &operator(),
        "consent.get",
        json!({"elicitationId":id,"clientFeatures":["secret-use-approval",FEATURE]}),
    )
    .await;
    assert_eq!(get["reply"]["result"]["state"], "pending", "{get}");
    insert(files, "v4-unsigned-get.json", &get);
}

async fn paired_v4_answer_samples(files: &mut std::collections::BTreeMap<String, Vec<u8>>) {
    let desktop_device = "55555555555555555555555555555555";
    let desktop = paired_desktop(desktop_device);
    let filing = vault_filing(&fleet_statement());
    for (name, operator, device) in [
        (
            "paired-phone-v4-decline.json",
            &production_phone(DEVICE),
            DEVICE,
        ),
        ("paired-desktop-v4-decline.json", &desktop, desktop_device),
    ] {
        let f = vault_fixture().await;
        let id = f.request(&vault(), filing.clone()).await;
        let answered = capture(
            &f,
            operator,
            "consent.answer",
            json!({"elicitationId":id,"choiceId":"decline","clientFeatures":["secret-use-approval",FEATURE]}),
        )
        .await;
        let result = &answered["reply"]["result"];
        assert_eq!(result["ok"], true, "{name}: {answered}");
        assert_eq!(
            result["elicitation"]["requesterLabel"],
            "reserved:claustrum"
        );
        assert_eq!(result["elicitation"]["answeredDevice"], device);
        assert_eq!(result["elicitation"]["answeredChoiceId"], "decline");

        let read = capture(&f, &vault(), "consent.get", json!({"elicitation_id":id})).await;
        let result = &read["reply"]["result"];
        assert_eq!(result["state"], "answered", "{name}: {read}");
        assert_eq!(result["answered_choice_id"], "decline");
        assert_eq!(result["answered_device"], device);
        assert!(result.get("secret_use_envelope_b64url").is_none());
        assert!(result.get("secret_use_signature_b64url").is_none());
        insert(
            files,
            name,
            &json!({"answer":answered,"requester_get":read}),
        );
    }

    let f = vault_fixture().await;
    let id = f.request(&vault(), filing.clone()).await;
    let params = answer_for_duration(&id, &filing, "session", true);
    let answered = capture(&f, &desktop, "consent.answer", params.clone()).await;
    let result = &answered["reply"]["result"];
    assert_eq!(result["ok"], true, "{answered}");
    let card = &result["elicitation"];
    assert_eq!(card["requesterLabel"], "reserved:claustrum");
    assert_eq!(card["answeredChoiceId"], "allow");
    assert_eq!(card["answeredDevice"], desktop_device);
    assert_eq!(
        card["secretUseAnswer"]["envelope_b64url"],
        params["envelope_b64url"]
    );
    assert_eq!(
        card["secretUseAnswer"]["signature_b64url"],
        params["signature_b64url"]
    );
    insert(files, "paired-desktop-v4-allow.json", &answered);
}

async fn non_vault_filing_refusal_samples(files: &mut std::collections::BTreeMap<String, Vec<u8>>) {
    for (name, module, filing) in [
        ("aft-fleet-filing-refusal.json", "aft", fleet_body()),
        (
            "cerebellum-fleet-filing-refusal.json",
            "cerebellum",
            fleet_body(),
        ),
        (
            "aft-fleet-local-v2-filing-refusal.json",
            "aft",
            local_fleet_body(),
        ),
    ] {
        let f = fixture().await;
        let stamp = filer(module, Some("agent-A"));
        let recorded = capture(&f, &stamp, "consent.request", filing).await;
        assert_eq!(
            recorded["reply"]["error"]["code"], "elicitation_requester_refused",
            "{name}: {recorded}"
        );
        assert!(f.rows()[0].is_empty(), "{name}: {recorded}");
        insert(
            files,
            name,
            &json!({"requester_label":format!("reserved:{module}"),"request":recorded}),
        );
    }
}

/// This computer's trusted Desktop: an unscoped, non-federated route that the
/// daemon stamped as the `alfonso-desktop` operator app.
pub fn local_desktop() -> Stamp {
    Stamp::from_bind(
        &subc_client_rs::RouteBindRequest::new(
            subc_client_rs::RouteHandle::detached(1, 1),
            subc_protocol::RouteTarget::ManagementSurface {
                module_id: "cingulate".into(),
            },
            subc_protocol::BindIdentity::new("desktop", "ignored"),
        )
        .with_principal(subc_protocol::Principal::Direct)
        .with_peer(
            subc_protocol::peer::RouteBindPeer::new().with_operator_app(Some(
                subc_protocol::peer::OperatorApp::new("alfonso-desktop", 1),
            )),
        ),
    )
}

/// The same statement under another request id, so the vault files a second card.
fn second_request(statement: &Value) -> Value {
    let mut second = statement.clone();
    let id = statement["request_id"].as_str().unwrap();
    second["request_id"] = json!(format!("{}Z", &id[..id.len() - 1]));
    second
}

/// Fleet cards that this computer's vault filed and this computer's trusted
/// Desktop answers. The Desktop asks the vault to authorize an Allow first, so
/// Approvals records only the choice: no envelope, no signature and no
/// answering device. An envelope on this route is refused as an extra member,
/// a signature because only a paired phone or Desktop signs; neither changes
/// either card.
async fn local_desktop_samples(files: &mut std::collections::BTreeMap<String, Vec<u8>>) {
    let features = json!(["secret-use-approval", FEATURE]);
    for (prefix, statement) in [
        ("local-desktop-v4", fleet_statement()),
        ("local-desktop-local-v2", local_fleet_statement()),
    ] {
        let f = vault_fixture().await;
        let desktop = local_desktop();
        let filing = vault_filing(&statement);
        let allowed = f.request(&vault(), filing.clone()).await;
        let declined = f
            .request(&vault(), vault_filing(&second_request(&statement)))
            .await;

        let list = capture(
            &f,
            &desktop,
            "consent.list_pending",
            json!({"clientFeatures":features}),
        )
        .await;
        let records = &list["reply"]["result"]["records"];
        assert_eq!(records.as_array().unwrap().len(), 2, "{prefix}: {list}");
        assert_eq!(records[0]["elicitationId"], allowed, "{prefix}: {list}");
        assert_eq!(records[1]["elicitationId"], declined, "{prefix}: {list}");
        insert(files, &format!("{prefix}-list.json"), &list);
        let get = capture(
            &f,
            &desktop,
            "consent.get",
            json!({"elicitationId":allowed,"clientFeatures":features}),
        )
        .await;
        let card = &get["reply"]["result"];
        assert_eq!(card["requesterLabel"], "reserved:claustrum", "{get}");
        assert_eq!(card["secretUse"]["computer"]["name"], "Study computer");
        insert(files, &format!("{prefix}-get.json"), &get);

        let before = f.rows();
        let signed = answer_for_duration(&allowed, &filing, "once", true);
        let with_members = |members: &[&str]| {
            let mut params =
                json!({"elicitationId":allowed,"choiceId":"allow","clientFeatures":features});
            for member in members {
                params[*member] = signed[*member].clone();
            }
            params
        };
        // An envelope alone is an extra member on a choice-only answer. Any
        // signature is refused earlier: only a paired phone or Desktop signs.
        let refused = capture(
            &f,
            &desktop,
            "consent.answer",
            with_members(&["envelope_b64url"]),
        )
        .await;
        assert_eq!(
            refused["reply"]["error"]["code"], "invalid_params",
            "{prefix}: {refused}"
        );
        insert(files, &format!("{prefix}-envelope-refusal.json"), &refused);
        let unsigned_desktop = "only a paired phone or Desktop can sign a secret-use answer";
        let alone = f
            .call(
                &desktop,
                "consent.answer",
                with_members(&["signature_b64url"]),
            )
            .await
            .unwrap_err();
        assert_eq!(alone["code"], "elicitation_invalid_answer", "{alone}");
        assert_eq!(alone["message"], unsigned_desktop, "{alone}");
        let refused = capture(
            &f,
            &desktop,
            "consent.answer",
            with_members(&["envelope_b64url", "signature_b64url"]),
        )
        .await;
        let error = &refused["reply"]["error"];
        assert_eq!(error["code"], "elicitation_invalid_answer", "{refused}");
        assert_eq!(error["message"], unsigned_desktop, "{refused}");
        insert(files, &format!("{prefix}-signature-refusal.json"), &refused);
        assert_eq!(f.rows(), before, "{prefix}: refusals leave both cards");

        for (name, id, choice) in [
            ("allow", &allowed, "allow"),
            ("decline", &declined, "decline"),
        ] {
            let answered = capture(
                &f,
                &desktop,
                "consent.answer",
                json!({"elicitationId":id,"choiceId":choice,"clientFeatures":features}),
            )
            .await;
            let reply = &answered["reply"]["result"];
            assert_eq!(reply["ok"], true, "{prefix}/{name}: {answered}");
            let card = &reply["elicitation"];
            assert_eq!(card["state"], "answered", "{prefix}/{name}");
            assert_eq!(card["answeredChoiceId"], choice, "{prefix}/{name}");
            assert_eq!(card["answeredSurface"], "operator_app", "{prefix}/{name}");
            assert!(card.get("answeredDevice").is_none(), "{prefix}/{name}");
            assert!(
                f.stored_record(id).secret_use_answer.is_none(),
                "{prefix}/{name}"
            );
            insert(files, &format!("{prefix}-{name}.json"), &answered);

            let read = capture(&f, &vault(), "consent.get", json!({"elicitation_id":id})).await;
            let result = &read["reply"]["result"];
            assert_eq!(result["state"], "answered", "{prefix}/{name}: {read}");
            assert_eq!(result["answered_choice_id"], choice, "{read}");
            assert!(result.get("answered_device").is_none(), "{read}");
            assert!(result.get("secret_use_answer").is_none(), "{read}");
            assert!(result.get("secret_use_envelope_b64url").is_none(), "{read}");
            assert!(
                result.get("secret_use_signature_b64url").is_none(),
                "{read}"
            );
            insert(files, &format!("{prefix}-{name}-requester-get.json"), &read);
        }
    }
}

/// How this computer's trusted Desktop reads a fleet card that has ended, for example
/// after the reply to its own answer was lost.
async fn local_desktop_ended_samples(files: &mut std::collections::BTreeMap<String, Vec<u8>>) {
    use ck_cingulate::Clock;

    let features = json!(["secret-use-approval", FEATURE]);
    let desktop = local_desktop();
    let mut ended = serde_json::Map::new();
    for (case, state, choice) in [
        ("allowed", "answered", Some("allow")),
        ("declined", "answered", Some("decline")),
        ("withdrawn", "withdrawn", None),
        ("expired", "expired", None),
    ] {
        let f = vault_fixture().await;
        let id = f.request(&vault(), vault_filing(&fleet_statement())).await;
        let get = json!({"elicitationId":id,"clientFeatures":features});
        if let Some(choice) = choice {
            let mut answer = get.clone();
            answer["choiceId"] = json!(choice);
            assert_eq!(f.ok(&desktop, "consent.answer", answer).await["ok"], true);
        } else if case == "withdrawn" {
            f.ok(&vault(), "consent.withdraw", json!({"elicitation_id":id}))
                .await;
        } else {
            let open = f.ok(&desktop, "consent.get", get.clone()).await;
            f.clock.set(open["expiresAtMs"].as_i64().unwrap());
        }
        let read = capture(&f, &desktop, "consent.get", get.clone()).await;
        let card = &read["reply"]["result"];
        assert_eq!(card["state"], state, "{case}: {read}");
        assert_eq!(card["answeredChoiceId"].as_str(), choice, "{case}: {read}");
        ended.insert(case.into(), read);

        // An ended card can be read for a day, counted from when it ended.
        let day = f.clock.now_ms() + cingulate_store::RETENTION_MS;
        f.clock.set(day - 1);
        assert_eq!(
            f.ok(&desktop, "consent.get", get.clone()).await["state"],
            state,
            "{case}"
        );
        f.clock.set(day);
        let gone = capture(&f, &desktop, "consent.get", get).await;
        assert_eq!(
            gone["reply"]["error"]["code"], "elicitation_not_found",
            "{case}: {gone}"
        );
        if case == "allowed" {
            ended.insert("allowed_a_day_later".into(), gone);
        }
    }
    insert(files, "local-desktop-v4-ended.json", &Value::Object(ended));
}

pub fn finish_corpus(
    corpus: &str,
    mut files: std::collections::BTreeMap<String, Vec<u8>>,
    check: bool,
) {
    use std::{collections::BTreeSet, fs};
    let root = support::corpus(corpus);
    files.insert(
        "README.md".into(),
        fs::read(root.join("README.md")).unwrap(),
    );
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    if check {
        let actual: BTreeSet<_> = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(actual, files.keys().cloned().collect(), "corpus coverage");
    }
    for (name, bytes) in &files {
        let path = root.join(name);
        if check {
            assert_eq!(fs::read(&path).unwrap(), *bytes, "{corpus}/{name}");
        } else if fs::read(&path).ok().as_deref() != Some(bytes) {
            fs::write(path, bytes).unwrap();
        }
    }
    println!(
        "{} {} {corpus} files from the Cingulate handlers",
        if check { "Checked" } else { "Generated" },
        files.len()
    );
}

pub fn paired_desktop(device: &str) -> Stamp {
    let mut stamp = operator();
    stamp.harness = format!("fed-app:{device}");
    stamp
}
