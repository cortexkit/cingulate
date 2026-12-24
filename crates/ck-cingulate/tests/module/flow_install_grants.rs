//! Automation install cards that carry the vault's prepared grant rows.

use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_grant::{
    Action, Decision, Effect, GrantInput, GrantPayload, Holder, RowInput, SecretDestination,
    SecretKind, Subject, SubjectKind,
};
use ck_cingulate::{PermissionsCallError, PermissionsCatalog, PermissionsRuntime};
use cortexkit_fleet_records::{Computers, Grant, Record};
use sha2::{Digest, Sha256};

const LOCAL: &str = "10000000000000000000000000000000";
const OTHER: &str = "20000000000000000000000000000000";
const ISSUED: u64 = 500;
const DELIVERY: u64 = 601_000;
const FEATURES: [&str; 2] = ["secret-use-approval", "flow-install-grants"];
const HOME_FEATURES: [&str; 2] = ["secret-use-approval", "flow-install-entry-statements"];
const FLEET_FEATURES: [&str; 4] = [
    "secret-use-approval",
    "flow-install-grants",
    "flow-install-entry-statements",
    "flow-install-fleet-statements",
];
const SIGNER: &str = "5656565656565656565656565656565656565656565656565656565656565656";
const PHONE_DEVICE: &str = "0123456789abcdef0123456789abcdef";

#[path = "signature_list.rs"]
mod signature_list;

/// Has no module list, and answers `callosum.computers_read` with this computer's machine id, or
/// refuses as Connected Devices does when it cannot answer.
struct ComputersRead(Option<&'static str>);

#[async_trait]
impl PermissionsRuntime for ComputersRead {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        Err("no module list".into())
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        _params: Value,
    ) -> Result<Value, PermissionsCallError> {
        assert_eq!((module, method), ("callosum", "callosum.computers_read"));
        match self.0 {
            Some(local) => Ok(json!({
                "self":{"machine_id":local,"fingerprint":"78".repeat(32),"name":"Study computer"},
                "computers":[]
            })),
            None => Err(PermissionsCallError::Refused("unknown_method".into())),
        }
    }
}

#[derive(Clone)]
struct Spec {
    id: u8,
    machine: &'static str,
    version: i64,
    record_issuer: &'static str,
    payload_issuer: &'static str,
    decision: Decision,
    rows: usize,
    delivery: u64,
    agent_holder: bool,
}

impl Default for Spec {
    fn default() -> Self {
        Self {
            id: 0x31,
            machine: LOCAL,
            version: 7,
            record_issuer: "claustrum",
            payload_issuer: "claustrum",
            decision: Decision::Use,
            rows: 1,
            delivery: DELIVERY,
            agent_holder: false,
        }
    }
}

fn identity() -> Value {
    json!({"flow_id":"daily-fetch","install_id":"install-A","version":7,
        "code_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"})
}

fn row(spec: &Spec, secret: &str) -> RowInput {
    let holder = if spec.agent_holder {
        Holder::Agent {
            agent_id: "agent-A".into(),
            workers: Some(false),
        }
    } else {
        Holder::Flow {
            machine_id: spec.machine.into(),
            flow_id: "daily-fetch".into(),
            install_id: "install-A".into(),
            version: spec.version,
            code_hash: identity()["code_hash"].as_str().unwrap().into(),
        }
    };
    RowInput {
        methods: (!spec.agent_holder).then(|| vec!["GET".into()]),
        holder,
        subject: Subject {
            kind: SubjectKind::Secret,
            id: secret.into(),
            destination: Some(SecretDestination {
                kind: SecretKind::AgentApiKey,
                r#use: json!({"host":"api.github.com","path_prefix":"/repos","location":"authorization_bearer"}),
                machine_id: None,
            }),
        },
        actions: vec![Action {
            id: "use".into(),
            effect: Effect::Send,
            label: "Use this secret".into(),
            definition_digest: "68830269f3dbeae0fb95c89a3522b703a9dde4cfd673c99db667954f3e4f8bbe"
                .into(),
        }],
        groups: vec![],
        resource: None,
    }
}

fn grant(spec: &Spec) -> Value {
    let grant_id = format!("{:02x}", spec.id).repeat(16);
    let rows = ["github-token", "other-token"][..spec.rows]
        .iter()
        .map(|secret| row(spec, secret))
        .collect();
    let payload = GrantPayload::encode(
        GrantInput {
            grant_id: grant_id.clone(),
            issuer: spec.payload_issuer.into(),
            decision: spec.decision,
            rows,
            computers: vec![LOCAL.into()],
            expires_at_ms: None,
            replaces: vec![],
        },
        ISSUED as i64,
    )
    .unwrap();
    let record = Grant {
        id: grant_id,
        fleet_id: "12".repeat(16),
        issuer: spec.record_issuer.into(),
        computers: Computers::Listed(vec![LOCAL.into()]),
        payload_digest: payload.payload_digest(),
        issued_at_ms: ISSUED,
        deliver_until_ms: spec.delivery,
    };
    json!({
        "record_b64url":URL_SAFE_NO_PAD.encode(Record::Grant(record).canonical_bytes().unwrap()),
        "payload_b64url":URL_SAFE_NO_PAD.encode(payload.canonical_bytes()),
    })
}

fn request_id(n: u8) -> String {
    format!("01HF7YAT0000000000000000{n:02}")
}

fn entry(n: u8, spec: Spec) -> Value {
    json!({"request_id":request_id(n),"grant":grant(&spec)})
}

fn grant_id(n: u8) -> String {
    format!("{n:02x}").repeat(16)
}

/// The real filing's first statement entry: same flow identity, local vault.
fn statement_entry() -> Value {
    let filing: Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/flow-install-secrets-v1/filing.json"
    ))
    .unwrap();
    filing["params"]["flow_install"]["secrets"][0].clone()
}

#[path = "../../../cingulate-vectors/tests/support/connect_flow_samples.rs"]
mod connect_flow_samples;

fn fleet_entry(source: &Value, case: &str) -> Value {
    let reply = &connect_flow_samples::requests(source, case)[0]["reply"];
    json!({"request_id":reply["request_id"],"statement_b64url":reply["statement_b64url"]})
}

fn filing(entries: Vec<Value>) -> Value {
    json!({
        "kind":"flow_install", "title":"Install daily-fetch",
        "prompt":"Review the automation and its vault access.",
        "options":[{"id":"install","label":"Install","effect":"grant"},{"id":"decline","label":"Decline","effect":"decline"}],
        "default":"decline", "on_expiry":"deny", "urgency":"normal", "material_damage":false,
        "late_execution":"notify_only", "scope":{}, "target":{"kind":"flow","label":"daily-fetch"},
        "flow_install":{"flow":"daily-fetch","flow_identity":identity(),"secrets":entries}
    })
}

fn two_grants() -> Value {
    filing(vec![
        entry(11, Spec::default()),
        entry(
            12,
            Spec {
                id: 0x32,
                ..Spec::default()
            },
        ),
    ])
}

fn basal() -> Stamp {
    flow_card_requester("basal", false)
}

async fn grant_fixture() -> Fixture {
    let f = Fixture::open(Some("m1")).await;
    f.handler
        .set_permissions_runtime(Arc::new(ComputersRead(Some(LOCAL))));
    f
}

/// A DER P-256 signature shape. Approvals checks only the shape; the guard
/// that applies the container verifies it.
fn der(byte: u8) -> String {
    let mut der = vec![0x30, 70];
    for value in [byte, byte + 1] {
        der.extend([0x02, 33, 0]);
        der.extend([value | 0x80; 32]);
    }
    URL_SAFE_NO_PAD.encode(der)
}

fn signature(grant: &str, byte: u8) -> Value {
    json!({"grant_id":grant,"signer":SIGNER,"signature_b64url":der(byte)})
}

fn answer_params(id: &str, choice: &str, features: &[&str], signatures: Option<Value>) -> Value {
    let mut params = json!({"elicitationId":id,"choiceId":choice,"clientFeatures":features});
    if let Some(signatures) = signatures {
        params["grantSignatures"] = signatures;
    }
    params
}

fn outbox(f: &Fixture) -> Vec<(String, String, Vec<u8>, String)> {
    let db = f.db();
    let mut statement = db
        .prepare("SELECT grant_id, elicitation_id, container, state FROM grant_card_outbox ORDER BY grant_id")
        .unwrap();
    statement
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

#[tokio::test]
async fn filing_checks_every_grant_entry_and_names_the_entry_and_field() {
    let f = grant_fixture().await;
    let mut both = entry(11, Spec::default());
    both["statement_b64url"] = statement_entry()["statement_b64url"].clone();
    let other = |n, spec| entry(n, spec);
    let cases: Vec<(&str, Value, &str, &str)> = vec![
        (
            "both forms",
            filing(vec![both]),
            "elicitation_invalid_request",
            "flow_install.secrets[0]: an entry carries statement_b64url or grant, never both",
        ),
        (
            "holder version differs from flow_identity",
            filing(vec![other(11, Spec { version: 8, ..Spec::default() })]),
            "elicitation_invalid_request",
            "flow_install.secrets[0].grant.payload_b64url.rows[0].holder: must be a flow holder equal to flow_identity",
        ),
        (
            "agent holder",
            filing(vec![other(11, Spec { agent_holder: true, ..Spec::default() })]),
            "elicitation_invalid_request",
            "flow_install.secrets[0].grant.payload_b64url.rows[0].holder",
        ),
        (
            "record issuer",
            filing(vec![other(11, Spec { record_issuer: "plexus", ..Spec::default() })]),
            "elicitation_invalid_request",
            "flow_install.secrets[0].grant.record_b64url.issuer: must be claustrum",
        ),
        (
            "payload issuer",
            filing(vec![other(11, Spec { payload_issuer: "plexus", ..Spec::default() })]),
            "elicitation_invalid_request",
            "flow_install.secrets[0].grant.payload_b64url.issuer: must be claustrum",
        ),
        (
            "decision",
            filing(vec![other(11, Spec { decision: Decision::Install, ..Spec::default() })]),
            "elicitation_invalid_request",
            "flow_install.secrets[0].grant.payload_b64url.decision: must be use",
        ),
        (
            "two rows",
            filing(vec![other(11, Spec { rows: 2, ..Spec::default() })]),
            "elicitation_invalid_request",
            "flow_install.secrets[0].grant.payload_b64url.rows: must hold exactly one row",
        ),
        (
            "duplicate grant ids",
            filing(vec![entry(11, Spec::default()), entry(12, Spec::default())]),
            "elicitation_invalid_request",
            "flow_install.secrets[1].grant.payload_b64url.grant_id: repeats the grant id",
        ),
        (
            "duplicate request ids",
            filing(vec![
                entry(11, Spec::default()),
                entry(11, Spec { id: 0x32, ..Spec::default() }),
            ]),
            "elicitation_duplicate_request_id",
            "duplicate secret request id",
        ),
        (
            "another computer",
            filing(vec![
                entry(11, Spec::default()),
                entry(12, Spec { id: 0x32, machine: OTHER, ..Spec::default() }),
            ]),
            "elicitation_invalid_request",
            "flow_install.secrets[1].grant.payload_b64url.rows[0].holder.machine_id: must be this computer's Connected Devices machine id",
        ),
        (
            "delivery deadline passed",
            filing(vec![other(11, Spec { delivery: 1_000, ..Spec::default() })]),
            "elicitation_invalid_request",
            "flow_install.secrets[0].grant.record_b64url.deliver_until_ms: has passed",
        ),
    ];
    for (name, body, code, message) in cases {
        let refused = f
            .unchanged_error(&basal(), "consent.request", body, code)
            .await;
        assert!(refused.contains(message), "{name}: {refused}");
    }
    let mut late = filing(vec![entry(11, Spec::default())]);
    late["expires_in_ms"] = json!(DELIVERY);
    let refused = f
        .unchanged_error(
            &basal(),
            "consent.request",
            late,
            "elicitation_invalid_request",
        )
        .await;
    assert!(
        refused.contains(
            "expires_in_ms: card expiry exceeds flow_install.secrets[0].grant deliver_until_ms"
        ),
        "{refused}"
    );
    assert!(outbox(&f).is_empty());
}

#[tokio::test]
async fn filing_waits_for_connected_devices_to_name_this_computer() {
    let f = Fixture::open(Some(OTHER)).await;
    // The daemon's machine id is not Connected Devices' id; only the latter counts.
    f.handler
        .set_permissions_runtime(Arc::new(ComputersRead(None)));
    let refused = f
        .unchanged_error(
            &basal(),
            "consent.request",
            two_grants(),
            "consent_unavailable",
        )
        .await;
    assert!(refused.contains("Connected Devices"), "{refused}");
    f.handler
        .set_permissions_runtime(Arc::new(ComputersRead(Some(LOCAL))));
    f.request(&basal(), two_grants()).await;
}

#[tokio::test]
async fn card_deadline_is_clamped_to_the_earliest_grant_delivery() {
    check_card_deadline(false).await;
}

#[tokio::test]
async fn tagged_card_deadline_is_clamped_to_the_earliest_grant_delivery() {
    check_card_deadline(true).await;
}

async fn check_card_deadline(tagged: bool) {
    let source = connect_flow_samples::source(tagged);
    let f = grant_fixture().await;
    let early = Spec {
        id: 0x32,
        delivery: 300_000,
        ..Spec::default()
    };
    // The fleet statement lasts longer than either grant's delivery deadline.
    let id = f
        .request(
            &basal(),
            filing(vec![
                entry(11, Spec::default()),
                fleet_entry(&source, "connection-item"),
                entry(12, early),
            ]),
        )
        .await;
    let card = ok(
        &f.handler,
        &paired_phone(),
        "consent.get",
        json!({"elicitationId":id,"clientFeatures":FLEET_FEATURES}),
    )
    .await;
    assert_eq!(card["expiresAtMs"], 300_000);
    ok(
        &f.handler,
        &basal(),
        "consent.withdraw",
        json!({"elicitation_id":id}),
    )
    .await;
    let mut filed = two_grants();
    filed["expires_in_ms"] = json!(5_000);
    let id = f.request(&basal(), filed).await;
    assert_eq!(
        requester_card(&f, &basal(), &id).await["expires_at_ms"],
        6_000
    );
}

#[tokio::test]
async fn readers_without_the_grant_feature_do_not_see_the_card() {
    check_readers_without_the_grant_feature(false).await;
}

#[tokio::test]
async fn tagged_readers_without_the_grant_feature_do_not_see_the_card() {
    check_readers_without_the_grant_feature(true).await;
}

async fn check_readers_without_the_grant_feature(tagged: bool) {
    let source = connect_flow_samples::source(tagged);
    let f = grant_fixture().await;
    let grants = f.request(&basal(), two_grants()).await;
    let mixed = f
        .request(
            &basal(),
            filing(vec![
                entry(
                    13,
                    Spec {
                        id: 0x33,
                        ..Spec::default()
                    },
                ),
                fleet_entry(&source, "connection-item"),
            ]),
        )
        .await;
    for (features, visible) in [
        (json!(["secret-use-approval"]), vec![]),
        (json!(["flow-install-grants"]), vec![]),
        (json!(FEATURES), vec![grants.clone()]),
        (json!(FLEET_FEATURES), vec![grants.clone(), mixed.clone()]),
    ] {
        let list = ok(
            &f.handler,
            &paired_phone(),
            "consent.list_pending",
            json!({"clientFeatures":features}),
        )
        .await;
        let ids: Vec<_> = list["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|card| card["elicitationId"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(ids, visible, "{features}");
    }
    for (id, features) in [
        (&grants, json!(["secret-use-approval"])),
        (
            &mixed,
            json!(["secret-use-approval", "flow-install-fleet-statements"]),
        ),
    ] {
        f.unchanged_error(
            &paired_phone(),
            "consent.get",
            json!({"elicitationId":id,"clientFeatures":features}),
            "elicitation_not_found",
        )
        .await;
        f.unchanged_error(
            &paired_phone(),
            "consent.answer",
            json!({"elicitationId":id,"choiceId":"decline","clientFeatures":features}),
            "elicitation_flow_install_grants_required",
        )
        .await;
    }
}

#[tokio::test]
async fn served_entries_carry_the_record_payload_and_rendered_rows() {
    let f = grant_fixture().await;
    let body = two_grants();
    let id = f.request(&basal(), body.clone()).await;
    let card = ok(
        &f.handler,
        &paired_phone(),
        "consent.get",
        json!({"elicitationId":id,"clientFeatures":FEATURES}),
    )
    .await;
    for index in 0..2 {
        let served = &card["flowInstall"]["secrets"][index];
        let filed = &body["flow_install"]["secrets"][index];
        assert_eq!(served["request_id"], filed["request_id"]);
        assert_eq!(
            served["grant"]["record_b64url"],
            filed["grant"]["record_b64url"]
        );
        assert_eq!(
            served["grant"]["payload_b64url"],
            filed["grant"]["payload_b64url"]
        );
        let rows = served["grant"]["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["methods"], json!(["GET"]));
        assert_eq!(rows[0]["holder"]["flow"]["version"], 7);
        assert!(rows[0]["subject"]["destination_line"].is_string());
        // The holder's computer is named from Connected Devices, as on grant cards.
        assert!(
            rows[0].to_string().contains("Study computer"),
            "{}",
            rows[0]
        );
    }
    // The requester's own read is unchanged: no rendered rows.
    let requester = requester_card(&f, &basal(), &id).await;
    assert!(requester["flow_install"]["secrets"][0]["grant"]
        .get("rows")
        .is_none());
}

#[tokio::test]
async fn approval_needs_exactly_one_well_formed_signature_per_grant() {
    let f = grant_fixture().await;
    let id = f.request(&basal(), two_grants()).await;
    let (a, b) = (grant_id(0x31), grant_id(0x32));
    let cases = [
        ("absent", None, "approve requires grantSignatures"),
        (
            "missing",
            Some(json!([signature(&a, 1)])),
            "exactly one signature for every grant entry",
        ),
        (
            "extra",
            Some(json!([
                signature(&a, 1),
                signature(&b, 3),
                signature(&grant_id(0x33), 5)
            ])),
            "names no grant entry",
        ),
        (
            "duplicate",
            Some(json!([signature(&a, 1), signature(&a, 3)])),
            "repeats an earlier signature",
        ),
        (
            "malformed signer",
            Some(json!([signature(&a, 1), {"grant_id":b,"signer":"AB","signature_b64url":der(3)}])),
            "grantSignatures[1].signer must be 64 lowercase hex characters",
        ),
        (
            "malformed signature",
            Some(
                json!([signature(&a, 1), {"grant_id":b,"signer":SIGNER,"signature_b64url":"AAAA"}]),
            ),
            "grantSignatures[1].signature_b64url must decode",
        ),
        (
            "unknown member",
            Some(
                json!([signature(&a, 1), {"grant_id":b,"signer":SIGNER,"signature_b64url":der(3),"note":1}]),
            ),
            "grantSignatures[1] contains an unknown member",
        ),
    ];
    for (name, signatures, message) in cases {
        for route in [paired_phone(), local_desktop()] {
            let refused = f
                .unchanged_error(
                    &route,
                    "consent.answer",
                    answer_params(&id, "install", &FEATURES, signatures.clone()),
                    "elicitation_invalid_answer",
                )
                .await;
            assert!(refused.contains(message), "{name}: {refused}");
        }
    }
    f.unchanged_error(
        &paired_phone(),
        "consent.answer",
        answer_params(
            &id,
            "decline",
            &FEATURES,
            Some(json!([signature(&a, 1), signature(&b, 3)])),
        ),
        "elicitation_invalid_answer",
    )
    .await;
    assert_eq!(requester_card(&f, &basal(), &id).await["state"], "pending");
    assert!(outbox(&f).is_empty());
}

#[tokio::test]
async fn grant_signatures_need_a_card_with_grant_entries() {
    let f = grant_fixture().await;
    let id = f.request(&basal(), filing(vec![statement_entry()])).await;
    f.unchanged_error(
        &paired_phone(),
        "consent.answer",
        answer_params(&id, "decline", &FEATURES, Some(json!([]))),
        "elicitation_invalid_answer",
    )
    .await;
}

/// Cards on which no fleet record is signed refuse a signed list instead of
/// ignoring it, on every choice.
#[tokio::test]
async fn a_signed_list_needs_a_card_with_records() {
    let f = grant_fixture().await;
    let home = f.request(&basal(), filing(vec![statement_entry()])).await;
    let plain = f.request(&carrier(), body()).await;
    let list = json!({"signer":SIGNER,"digests":["01".repeat(32), "02".repeat(32)],
        "signature_b64url":der(1)});
    for (id, choices) in [
        (home, ["install", "decline"]),
        (plain, ["allow_once", "deny"]),
    ] {
        for choice in choices {
            let mut params = answer_params(&id, choice, &HOME_FEATURES, None);
            params["grantListSignature"] = list.clone();
            let refused = f
                .unchanged_error(
                    &paired_phone(),
                    "consent.answer",
                    params,
                    "elicitation_invalid_answer",
                )
                .await;
            assert!(refused.contains("grantListSignature requires"), "{refused}");
        }
    }
}

async fn approve(f: &Fixture, route: &Stamp, id: &str, features: &[&str], extra: Value) -> Value {
    let mut params = answer_params(
        id,
        "install",
        features,
        Some(json!([
            signature(&grant_id(0x32), 3),
            signature(&grant_id(0x31), 1)
        ])),
    );
    for (key, value) in extra.as_object().unwrap() {
        params[key] = value.clone();
    }
    ok(&f.handler, route, "consent.answer", params).await
}

#[tokio::test]
async fn approval_queues_one_container_per_grant_for_requester_reads() {
    for route in [paired_phone(), paired_desktop(), local_desktop()] {
        let f = grant_fixture().await;
        let id = f.request(&basal(), two_grants()).await;
        let reply = approve(&f, &route, &id, &FEATURES, json!({})).await;
        assert_eq!(reply["ok"], true, "{reply}");
        assert_eq!(reply["elicitation"]["answeredChoiceId"], "install");
        assert!(reply["elicitation"].get("secretUseAnswer").is_none());
        let rows = outbox(&f);
        assert_eq!(rows.len(), 2);
        for ((grant, card, _, state), expected) in rows.iter().zip([0x31, 0x32]) {
            assert_eq!(*grant, grant_id(expected));
            assert_eq!(*card, id);
            assert_eq!(state, "unpublished");
        }
        let read = requester_card(&f, &basal(), &id).await;
        assert_eq!(
            read["grant_containers"],
            json!([
                {"request_id":request_id(11),"grant_id":grant_id(0x31),
                 "container_b64url":URL_SAFE_NO_PAD.encode(&rows[0].2)},
                {"request_id":request_id(12),"grant_id":grant_id(0x32),
                 "container_b64url":URL_SAFE_NO_PAD.encode(&rows[1].2)},
            ])
        );
        // The container is the stored record and payload with this signature.
        let container: Value = serde_json::from_slice(&rows[0].2).unwrap();
        assert_eq!(container["signature"], der(1));
        let awaited = ok(
            &f.handler,
            &basal(),
            "consent.await",
            json!({"elicitation_id":id,"timeout_ms":0}),
        )
        .await;
        assert_eq!(awaited["grant_containers"], read["grant_containers"]);
        let answers = ok(&f.handler, &basal(), "consent.answers", json!({"since":0})).await;
        assert_eq!(
            answers["records"][0]["grant_containers"],
            read["grant_containers"]
        );
        let repeat = approve(&f, &route, &id, &FEATURES, json!({})).await;
        assert_eq!(repeat["alreadyAnswered"], true, "{repeat}");
        let other = ok(
            &f.handler,
            &route,
            "consent.answer",
            answer_params(
                &id,
                "install",
                &FEATURES,
                Some(json!([
                    signature(&grant_id(0x31), 5),
                    signature(&grant_id(0x32), 3)
                ])),
            ),
        )
        .await;
        assert_eq!(other["code"], "conflict");
        assert_eq!(outbox(&f).len(), 2);
    }
}

/// An app draws the card again from the refusal, so its keys keep their lines.
#[tokio::test]
async fn a_refused_answer_returns_the_card_that_a_read_returns() {
    let f = grant_fixture().await;
    let mut request = two_grants();
    request["require_presence"] = json!(true);
    let id = f.request(&basal(), request).await;
    let mut card = ok(
        &f.handler,
        &paired_desktop(),
        "consent.get",
        json!({"elicitationId":id, "clientFeatures":FEATURES}),
    )
    .await;
    for secret in card["flowInstall"]["secrets"].as_array().unwrap() {
        assert_eq!(secret["grant"]["rows"].as_array().unwrap().len(), 1);
    }
    // No daemon connection here, so "Verify it's you" can't succeed.
    let reply = approve(&f, &paired_desktop(), &id, &FEATURES, json!({})).await;
    assert_eq!(reply["code"], "elicitation_presence_required", "{reply}");
    // An app takes this member only from a read of the card. A reply to an answer
    // doesn't look up which modules read signed lists.
    let member = card.as_object_mut().unwrap().remove("signatureList");
    assert!(member.is_some());
    assert_eq!(reply["elicitation"], card);
}

#[tokio::test]
async fn an_install_card_cannot_repeat_a_grant_of_another_card() {
    let f = grant_fixture().await;
    let id = f.request(&basal(), two_grants()).await;
    assert_eq!(f.request(&basal(), two_grants()).await, id);
    let overlapping = filing(vec![entry(
        13,
        Spec {
            id: 0x32,
            ..Spec::default()
        },
    )]);
    let code = "elicitation_request_conflict";
    error(
        &f.handler,
        &basal(),
        "consent.request",
        overlapping.clone(),
        code,
    )
    .await;
    let reply = approve(&f, &paired_phone(), &id, &FEATURES, json!({})).await;
    assert_eq!(reply["ok"], true);
    for filed in [two_grants(), overlapping] {
        error(&f.handler, &basal(), "consent.request", filed, code).await;
    }
}

#[tokio::test]
async fn decline_carries_no_signature_and_reads_no_containers() {
    let f = grant_fixture().await;
    let id = f.request(&basal(), two_grants()).await;
    let reply = ok(
        &f.handler,
        &paired_phone(),
        "consent.answer",
        answer_params(&id, "decline", &FEATURES, None),
    )
    .await;
    assert_eq!(reply["ok"], true);
    assert!(requester_card(&f, &basal(), &id)
        .await
        .get("grant_containers")
        .is_none());
    assert!(outbox(&f).is_empty());
}

#[tokio::test]
async fn home_statement_approvals_keep_their_paired_envelope() {
    let f = grant_fixture().await;
    let statement = statement_entry();
    let id = f.request(&basal(), filing(vec![statement.clone()])).await;
    let bytes = URL_SAFE_NO_PAD
        .decode(statement["statement_b64url"].as_str().unwrap())
        .unwrap();
    let envelope = serde_jcs::to_vec(&json!({
        "v":"ck-secret-use-envelope/v1", "decision":"allow", "device_fingerprint":PHONE_DEVICE,
        "duration":"version", "grant_expires_at_ms":0, "issued_at_ms":1_000,
        "items":[{"request_id":statement["request_id"],
            "statement_sha256":format!("{:x}", Sha256::digest(&bytes))}]
    }))
    .unwrap();
    // Without the envelope the statement entry is not approved.
    f.unchanged_error(
        &paired_phone(),
        "consent.answer",
        answer_params(&id, "install", &HOME_FEATURES, None),
        "elicitation_invalid_request",
    )
    .await;
    let mut params = answer_params(&id, "install", &HOME_FEATURES, None);
    params["envelope_b64url"] = json!(URL_SAFE_NO_PAD.encode(&envelope));
    let reply = ok(&f.handler, &paired_phone(), "consent.answer", params).await;
    assert_eq!(reply["ok"], true, "{reply}");
    let binding = &reply["elicitation"]["secretUseAnswer"];
    assert_eq!(
        binding["items"],
        json!([{"request_id":statement["request_id"],"decision":"allow"}])
    );
    assert!(outbox(&f).is_empty());
}

#[tokio::test]
async fn fleet_flow_statement_shapes_are_closed() {
    check_fleet_flow_statement_shapes(false).await;
}

#[tokio::test]
async fn tagged_fleet_flow_statement_shapes_are_closed() {
    check_fleet_flow_statement_shapes(true).await;
}

async fn check_fleet_flow_statement_shapes(tagged: bool) {
    let source = connect_flow_samples::source(tagged);
    let f = grant_fixture().await;
    let connect = fleet_entry(&source, "connection-item");
    let bound = fleet_entry(&source, "fleet-bound-credential-v2-granted");
    for entry in [&connect, &bound] {
        let statement: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(entry["statement_b64url"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        for (field, value) in [
            ("mode", None),
            ("mode", Some(Value::Null)),
            ("mode", Some(json!("home"))),
            (
                "asking_member_id",
                Some(json!("fed-computer:10000000000000000000000000000000")),
            ),
            ("extra", Some(json!(false))),
        ] {
            let mut changed = statement.clone();
            if let Some(value) = value {
                changed[field] = value;
            } else {
                changed.as_object_mut().unwrap().remove(field);
            }
            let mut entry = entry.clone();
            entry["statement_b64url"] =
                json!(URL_SAFE_NO_PAD.encode(serde_jcs::to_vec(&changed).unwrap()));
            f.unchanged_error(
                &basal(),
                "consent.request",
                filing(vec![entry]),
                "elicitation_invalid_flow_secrets",
            )
            .await;
        }
        let mut changed = statement;
        changed["durations"] = json!(["once"]);
        let mut entry = entry.clone();
        entry["statement_b64url"] =
            json!(URL_SAFE_NO_PAD.encode(serde_jcs::to_vec(&changed).unwrap()));
        f.unchanged_error(
            &basal(),
            "consent.request",
            filing(vec![entry]),
            "elicitation_invalid_flow_durations",
        )
        .await;
    }
    f.request(&basal(), filing(vec![connect, bound])).await;
}

#[tokio::test]
async fn home_flow_statements_cannot_be_filed_with_grant_rows() {
    let f = grant_fixture().await;
    for entries in [
        vec![entry(11, Spec::default()), statement_entry()],
        vec![statement_entry(), entry(11, Spec::default())],
    ] {
        f.unchanged_error(
            &basal(),
            "consent.request",
            filing(entries),
            "elicitation_invalid_request",
        )
        .await;
    }
}
