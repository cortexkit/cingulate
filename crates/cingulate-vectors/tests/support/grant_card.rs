use std::{collections::BTreeMap, fs, sync::Arc};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_grant::{
    Action, Decision, Effect, GrantInput, GrantPayload, Holder, RowInput, Subject, SubjectKind,
};
use ck_cingulate::{PermissionsCallError, PermissionsRuntime, Stamp};
use cortexkit_fleet_records::{Computers, Context, DeviceKey, Grant, KeyBook, Kind, Record};
use serde_json::{json, value::RawValue, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{consumer::CatalogList, HandlerOutcome, RouteBindRequest, RouteHandle};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    BindIdentity, Principal, RouteTarget,
};

use crate::{
    support::{self, Fixture},
    watch_pending::Watch,
};

pub const CORPUS: &str = "grant-card-v1";
pub const NOW: u64 = 1_800_000_000_000;
pub const DELIVERY: u64 = NOW + 600_000;
pub const FEATURE: &str = "grant-card";
const LOCAL: &str = "10000000000000000000000000000000";
const PAIRED: &str = "20000000000000000000000000000000";
const GRANT_ID: &str = "abcdef01000000000000000000000000";

fn bind(harness: &str, principal: Principal) -> RouteBindRequest {
    RouteBindRequest::new(
        RouteHandle::detached(1, 1),
        RouteTarget::ManagementSurface {
            module_id: "cingulate".into(),
        },
        BindIdentity::new(harness, "ignored"),
    )
    .with_principal(principal)
}

fn reserved(module: &str) -> Principal {
    Principal::Reserved {
        module_id: module.into(),
    }
}

pub fn filer(issuer: &str) -> Stamp {
    Stamp::from_bind(&bind("grant-filer", reserved(issuer)))
}

fn paired(surface: &str) -> Stamp {
    Stamp::from_bind(&bind(
        &format!("fed-{surface}:{PAIRED}"),
        reserved("callosum"),
    ))
}

pub fn phone() -> Stamp {
    paired("phone")
}

fn desktop() -> Stamp {
    Stamp::from_bind(&bind("desktop", Principal::Direct).with_peer(
        RouteBindPeer::new().with_operator_app(Some(OperatorApp::new("alfonso-desktop", 1))),
    ))
}

pub async fn fixture() -> Fixture {
    let f = Fixture::open(Some(LOCAL)).await;
    f.clock.set(NOW as i64);
    f
}

fn statement(issuer: &str, delivery: u64) -> (Grant, GrantPayload) {
    let computers = vec![LOCAL.into(), PAIRED.into()];
    let issued_at_ms = NOW - 1_000;
    let payload = GrantPayload::encode(
        GrantInput {
            grant_id: GRANT_ID.into(),
            issuer: issuer.into(),
            decision: Decision::Use,
            rows: vec![RowInput {
                holder: Holder::Agent {
                    agent_id: "agent-example".into(),
                },
                subject: Subject {
                    kind: SubjectKind::Connection,
                    id: "connection:notes".into(),
                },
                resource: None,
                actions: vec![Action {
                    id: "notes.list".into(),
                    definition_digest: "34".repeat(32),
                    label: "List notes".into(),
                    effect: Effect::Read,
                }],
            }],
            computers: computers.clone(),
            expires_at_ms: None,
            replaces: vec![],
        },
        issued_at_ms as i64,
    )
    .unwrap();
    (
        Grant {
            id: GRANT_ID.into(),
            fleet_id: "12".repeat(16),
            issuer: LOCAL.into(),
            computers: Computers::Listed(computers),
            payload_digest: payload.payload_digest(),
            issued_at_ms,
            deliver_until_ms: delivery,
        },
        payload,
    )
}

fn encode(record: Grant, payload: &GrantPayload) -> Value {
    json!({"kind":"grant", "grant":{
        "record_b64url":URL_SAFE_NO_PAD.encode(Record::Grant(record).canonical_bytes().unwrap()),
        "payload_b64url":URL_SAFE_NO_PAD.encode(payload.canonical_bytes())
    }})
}

pub fn filing(issuer: &str, delivery: u64) -> Value {
    let (record, payload) = statement(issuer, delivery);
    encode(record, &payload)
}

pub fn get(id: &str) -> Value {
    json!({"elicitationId":id,"clientFeatures":[FEATURE]})
}

fn answer(id: &str, choice: &str) -> Value {
    let mut params = get(id);
    params["choiceId"] = json!(choice);
    params
}

pub fn approval(id: &str, signer: &str, signature: &[u8]) -> Value {
    let mut params = answer(id, "approve");
    params["grantSignature"] = json!({
        "signer": signer,
        "signature_b64url": URL_SAFE_NO_PAD.encode(signature),
    });
    params
}

fn p256_shape() -> Vec<u8> {
    let mut der = vec![0x30, 70];
    for byte in [0x80, 0x81] {
        der.extend([0x02, 33, 0]);
        der.extend([byte; 32]);
    }
    der
}

fn computers_read() -> Value {
    json!({
        "method": "callosum.computers_read", "params": {"machine_ids":[LOCAL, PAIRED]},
        "reply": {
            "self":{"machine_id":LOCAL,"fingerprint":"78".repeat(32),"name":"Study computer"},
            "computers":[{"machine_id":PAIRED,"fingerprint":"90".repeat(32),"name":"Travel computer"}]
        }
    })
}

pub enum NameRead {
    Named,
    Refused,
    Unresponsive,
}

#[async_trait]
impl PermissionsRuntime for NameRead {
    async fn catalog(&self) -> Result<CatalogList, String> {
        panic!("grant rendering should not query the daemon catalog")
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        let exchange = computers_read();
        assert_eq!(module, "callosum");
        assert_eq!(method, exchange["method"]);
        assert_eq!(params, exchange["params"]);
        match self {
            Self::Named => Ok(exchange["reply"].clone()),
            Self::Refused => Err(PermissionsCallError::Refused("unknown_method".into())),
            Self::Unresponsive => std::future::pending().await,
        }
    }
}

async fn capture(f: &Fixture, stamp: &Stamp, method: &str, params: Value) -> Value {
    let reply = match f.call(stamp, method, params.clone()).await {
        Ok(result) => json!({"result":result}),
        Err(error) => json!({"error":error}),
    };
    json!({"method":method,"params":params,"reply":reply})
}

fn refused(case: &Value, code: &str, message: &str) {
    assert_eq!(case["reply"]["error"]["code"], code, "{case}");
    assert!(
        case["reply"]["error"]["message"]
            .as_str()
            .unwrap()
            .contains(message),
        "{case}"
    );
}

async fn shape_refusals(f: &Fixture, operator: &Stamp, id: &str, cases: &mut Value) {
    let valid = approval(id, &"56".repeat(32), &p256_shape());
    let mut params = valid.clone();
    params["requester"] = json!("reserved:plexus");
    let mut refusals = vec![
        (
            "approve-missing-signature",
            answer(id, "approve"),
            "approve requires grantSignature",
        ),
        ("approve-extra-member", params, "grant approval takes only"),
    ];
    for (name, field, value, message) in [
        (
            "approve-signature-not-object",
            None,
            Value::Null,
            "approve requires grantSignature",
        ),
        (
            "approve-signature-extra-member",
            Some("key"),
            json!("key bytes"),
            "unknown member",
        ),
        (
            "approve-signer-not-hex",
            Some("signer"),
            json!("z".repeat(64)),
            "64 lowercase hex",
        ),
        (
            "approve-signer-uppercase",
            Some("signer"),
            json!("A".repeat(64)),
            "64 lowercase hex",
        ),
        (
            "approve-signer-wrong-length",
            Some("signer"),
            json!("56".repeat(31)),
            "64 lowercase hex",
        ),
        (
            "approve-signer-not-string",
            Some("signer"),
            json!(42),
            "64 lowercase hex",
        ),
        (
            "approve-signature-not-string",
            Some("signature_b64url"),
            json!(42),
            "must be unpadded base64url",
        ),
        (
            "approve-signature-padded",
            Some("signature_b64url"),
            json!(format!("{}=", URL_SAFE_NO_PAD.encode(p256_shape()))),
            "must be unpadded base64url",
        ),
        (
            "approve-signature-bad-base64url",
            Some("signature_b64url"),
            json!("///+"),
            "must be unpadded base64url",
        ),
        (
            "approve-signature-too-long",
            Some("signature_b64url"),
            json!(URL_SAFE_NO_PAD.encode([0; 257])),
            "must be unpadded base64url",
        ),
        (
            "approve-signature-wrong-length",
            Some("signature_b64url"),
            json!(URL_SAFE_NO_PAD.encode([0; 255])),
            "must decode to 256 bytes or a P-256 DER sequence",
        ),
        (
            "approve-signature-not-der",
            Some("signature_b64url"),
            json!(URL_SAFE_NO_PAD.encode([0; 72])),
            "must decode to 256 bytes or a P-256 DER sequence",
        ),
        (
            "approve-signature-wrong-der-length",
            Some("signature_b64url"),
            json!(URL_SAFE_NO_PAD.encode([0x30, 6, 0x02, 1, 1, 0x02, 1, 2, 0])),
            "must decode to 256 bytes or a P-256 DER sequence",
        ),
        (
            "approve-signature-not-der-integers",
            Some("signature_b64url"),
            json!(URL_SAFE_NO_PAD.encode([0x30, 6, 0x04, 1, 1, 0x02, 1, 2])),
            "must decode to 256 bytes or a P-256 DER sequence",
        ),
    ] {
        let mut params = valid.clone();
        if let Some(field) = field {
            params["grantSignature"][field] = value;
        } else {
            params["grantSignature"] = value;
        }
        refusals.push((name, params, message));
    }
    for (field, message) in [
        ("signer", "64 lowercase hex"),
        ("signature_b64url", "must be unpadded base64url"),
    ] {
        let mut params = valid.clone();
        params["grantSignature"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        refusals.push((
            if field == "signer" {
                "approve-missing-signer"
            } else {
                "approve-missing-signature-bytes"
            },
            params,
            message,
        ));
    }
    for (name, params, message) in refusals {
        cases[name] = capture(f, operator, "consent.answer", params).await;
        refused(&cases[name], "elicitation_invalid_answer", message);
        assert_eq!(
            f.stored_record(id).state,
            cingulate_store::State::Pending,
            "{name}"
        );
    }
}

pub async fn cases() -> Value {
    let f = fixture().await;
    let sender = filer("plexus");
    let operator = phone();
    let features = json!({"clientFeatures":[FEATURE]});
    f.pin_store_instance("0123456789abcdef0123456789abcdef");
    f.handler.set_permissions_runtime(Arc::new(NameRead::Named));
    let mut watch = Watch::open(&f.handler, &operator, features.clone());
    let mut hidden = Watch::open(&f.handler, &operator, json!({}));
    let reread = watch.next_value().await;
    let hidden_reread = hidden.next_value().await;
    assert_eq!(reread, json!({"type":"reread"}));
    assert_eq!(hidden_reread, reread);

    let mut valid = filing("plexus", DELIVERY);
    valid["requester_ref"] = json!("notes-setup-1");
    valid["dedup_key"] = json!("notes-setup");
    valid["expires_in_ms"] = json!(60_000);
    let file = capture(&f, &sender, "consent.request", valid.clone()).await;
    let id = file["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("main grant filing failed: {}", file["reply"]))
        .to_owned();
    let mut cases = json!({"file":file});
    let changed = watch.next_value().await;
    assert_eq!(changed["type"], "changed");
    hidden.quiet().await;
    watch.unsubscribe();
    hidden.unsubscribe();
    assert!(matches!(watch.outcome().await, HandlerOutcome::Streamed));
    assert!(matches!(hidden.outcome().await, HandlerOutcome::Streamed));

    cases["get"] = capture(&f, &operator, "consent.get", get(&id)).await;
    let card = cases["get"]["reply"]["result"].clone();
    assert_eq!(card, changed["card"]);
    assert_eq!(card["title"], "Allow this access?");
    assert_eq!(card["requesterName"], "Service Connections");
    assert_eq!(
        card["facts"],
        json!([{"label":"Can read", "value":"List notes"}])
    );
    assert_eq!(card["default"], "decline");
    assert_eq!(card["onExpiry"], "deny");
    assert_eq!(card["expiresAtMs"], NOW + 60_000);
    assert_eq!(card["options"][0]["id"], "approve");
    assert_eq!(card["options"][0]["effect"], "grant");
    assert_eq!(card["options"][1]["id"], "decline");
    assert_eq!(card["options"][1]["effect"], "decline");
    assert_eq!(
        card["grant"]["record_b64url"],
        valid["grant"]["record_b64url"]
    );
    assert_eq!(
        card["grant"]["payload_b64url"],
        valid["grant"]["payload_b64url"]
    );
    let rendered = &card["grant"]["card"];
    assert_eq!(rendered["computers"][0]["name"], "Study computer");
    assert_eq!(rendered["computers"][1]["name"], "Travel computer");
    assert_eq!(rendered["computers"][0]["name_source"], "paired");
    assert_eq!(
        rendered["rows"][0]["holder"],
        json!({"id":"agent-example","name":"agent-example","name_source":"unknown"})
    );
    assert_eq!(rendered["rows"][0]["subject"]["name_source"], "unknown");

    cases["list"] = capture(&f, &operator, "consent.list_pending", features.clone()).await;
    assert_eq!(cases["list"]["reply"]["result"]["records"], json!([card]));
    let revision = &cases["list"]["reply"]["result"]["revision"];
    cases["list-without-feature"] = capture(
        &f,
        &operator,
        "consent.list_pending",
        json!({"if_revision":revision}),
    )
    .await;
    assert_eq!(
        cases["list-without-feature"]["reply"]["result"]["records"],
        json!([])
    );
    cases["get-without-feature"] =
        capture(&f, &operator, "consent.get", json!({"elicitationId":id})).await;
    refused(
        &cases["get-without-feature"],
        "elicitation_not_found",
        "not found",
    );

    for (name, read) in [
        ("get-name-read-refused", NameRead::Refused),
        ("get-name-read-timeout", NameRead::Unresponsive),
    ] {
        f.handler.set_permissions_runtime(Arc::new(read));
        cases[name] = capture(&f, &operator, "consent.get", get(&id)).await;
        let computers = &cases[name]["reply"]["result"]["grant"]["card"]["computers"];
        assert_eq!(computers[0]["name"], "Unknown computer ‹10000000›");
        assert_eq!(computers[1]["name_source"], "unknown");
    }
    f.handler.set_permissions_runtime(Arc::new(NameRead::Named));

    let mut bad_record = valid.clone();
    bad_record["grant"]["record_b64url"] = json!(URL_SAFE_NO_PAD.encode(b"not a record"));
    let mut bad_payload = valid.clone();
    bad_payload["grant"]["payload_b64url"] = json!(URL_SAFE_NO_PAD.encode(b"not a payload"));
    let (mut wrong_digest, payload) = statement("plexus", DELIVERY);
    wrong_digest.payload_digest = "00".repeat(32);
    let mut too_long = valid.clone();
    too_long["expires_in_ms"] = json!(DELIVERY - NOW + 1);
    let mut extra = valid.clone();
    extra["require_presence"] = json!(true);
    let mut nested_extra = valid.clone();
    nested_extra["grant"]["title"] = json!("Filer text");
    for (name, params, message) in [
        (
            "bad-record",
            bad_record,
            "grant.record_b64url: record_invalid",
        ),
        (
            "bad-payload",
            bad_payload,
            "grant.payload_b64url: invalid_json",
        ),
        (
            "digest-mismatch",
            encode(wrong_digest, &payload),
            "payload_digest_mismatch",
        ),
        (
            "delivery-expired",
            filing("plexus", NOW - 1),
            "deliver_until_ms: has passed",
        ),
        (
            "expiry-after-delivery",
            too_long,
            "expires_in_ms: card expiry exceeds deliver_until_ms",
        ),
        ("filing-extra-member", extra, "grant filing: unknown member"),
        ("grant-extra-member", nested_extra, "grant: unknown member"),
    ] {
        cases[name] = capture(&f, &sender, "consent.request", params).await;
        refused(&cases[name], "elicitation_invalid_request", message);
    }
    cases["issuer-mismatch"] =
        capture(&f, &filer("claustrum"), "consent.request", valid.clone()).await;
    refused(
        &cases["issuer-mismatch"],
        "elicitation_requester_refused",
        "issuer must match",
    );
    cases["unauthorized-filer"] = capture(&f, &filer("broca"), "consent.request", valid).await;
    refused(
        &cases["unauthorized-filer"],
        "elicitation_requester_refused",
        "reserved:broca",
    );

    let mut decline_signature = answer(&id, "decline");
    decline_signature["grantSignature"] = Value::Null;
    let mut unsigned_feature = answer(&id, "decline");
    unsigned_feature
        .as_object_mut()
        .unwrap()
        .remove("clientFeatures");
    for (name, stamp, params, code, message) in [
        (
            "decline-with-signature",
            operator.clone(),
            decline_signature,
            "elicitation_invalid_answer",
            "decline must not carry grantSignature",
        ),
        (
            "answer-without-feature",
            operator.clone(),
            unsigned_feature,
            "elicitation_grant_card_required",
            "clientFeatures grant-card",
        ),
        (
            "answer-simulator",
            paired("sim"),
            answer(&id, "decline"),
            "elicitation_operator_required",
            "operator surface required",
        ),
    ] {
        cases[name] = capture(&f, &stamp, "consent.answer", params).await;
        refused(&cases[name], code, message);
        assert_eq!(f.stored_record(&id).state, cingulate_store::State::Pending);
    }
    shape_refusals(&f, &operator, &id, &mut cases).await;
    let mut without_feature = approval(&id, &"56".repeat(32), &p256_shape());
    without_feature
        .as_object_mut()
        .unwrap()
        .remove("clientFeatures");
    cases["approve-without-feature"] =
        capture(&f, &operator, "consent.answer", without_feature).await;
    refused(
        &cases["approve-without-feature"],
        "elicitation_grant_card_required",
        "clientFeatures grant-card",
    );
    assert_eq!(f.stored_record(&id).state, cingulate_store::State::Pending);

    cases["decline"] = capture(&f, &operator, "consent.answer", answer(&id, "decline")).await;
    assert_eq!(cases["decline"]["reply"]["result"]["ok"], true);
    let reply = &cases["decline"]["reply"]["result"]["elicitation"];
    assert_eq!(reply["answeredChoiceId"], "decline");
    assert!(reply.get("presence").is_none());
    cases["requester-get"] =
        capture(&f, &sender, "consent.get", json!({"elicitation_id":id})).await;
    cases["requester-await"] = capture(
        &f,
        &sender,
        "consent.await",
        json!({"elicitation_id":id,"timeout_ms":0}),
    )
    .await;
    cases["requester-answers"] = capture(&f, &sender, "consent.answers", json!({"since":0})).await;
    let requested = &cases["requester-get"]["reply"]["result"];
    assert_eq!(requested["state"], "answered");
    assert_eq!(requested["answered_choice_id"], "decline");
    assert_eq!(requested["requester_ref"], "notes-setup-1");
    assert!(requested.get("grant_container_b64url").is_none());
    assert_eq!(requested, &cases["requester-await"]["reply"]["result"]);
    assert_eq!(
        cases["requester-answers"]["reply"]["result"]["records"],
        json!([requested])
    );
    let outbox_count: i64 = f
        .sql()
        .query_row("SELECT count(*) FROM grant_card_outbox", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(outbox_count, 0);

    for (issuer, desktop) in [("claustrum", paired("app")), ("cerebellum", desktop())] {
        let guard = filer(issuer);
        let case = capture(&f, &guard, "consent.request", filing(issuer, DELIVERY)).await;
        let id = case["reply"]["result"]["elicitation_id"]
            .as_str()
            .unwrap_or_else(|| panic!("{issuer} filing failed: {}", case["reply"]));
        let declined = capture(&f, &desktop, "consent.answer", answer(id, "decline")).await;
        assert_eq!(declined["reply"]["result"]["ok"], true);
        assert_eq!(
            declined["reply"]["result"]["elicitation"]["expiresAtMs"],
            DELIVERY
        );
        cases[format!("file-{issuer}")] = case;
        cases[format!("decline-{issuer}")] = declined;
    }

    json!({
        "cases":cases,
        "approvals": {
            "p256": approved_cases(&phone(), &"56".repeat(32), &p256_shape()).await,
            "rsa2048": approved_cases(&desktop(), &"67".repeat(32), &[0xA5; 256]).await,
        },
        "computers_read":computers_read(),
        "watch_with_feature":{ "params":features, "items":[reread, changed] },
        "watch_without_feature":{ "params":{}, "items":[hidden_reread] }
    })
}

struct UntrustedSigner<'a>(&'a str);

impl KeyBook for UntrustedSigner<'_> {
    fn device(&self, fingerprint: &str) -> Option<DeviceKey> {
        assert_eq!(fingerprint, self.0);
        None
    }

    fn computer(&self, _: &str) -> Vec<[u8; 32]> {
        panic!("a grant approval must name a device signer")
    }
}

fn assert_container(bytes: &[u8], filing: &Value, signer: &str, signature: &[u8]) {
    // The crate decodes the container before consulting the KeyBook. The
    // synthetic signature only needs to reach lookup with the right signer.
    let context = Context {
        expected_kinds: &[Kind::Grant],
        fleet_id: &"12".repeat(16),
        machine_id: LOCAL,
        now_ms: NOW,
        keys: &UntrustedSigner(signer),
        first_apply: true,
    };
    assert_eq!(
        cortexkit_fleet_records::verify(bytes, &context),
        Err(cortexkit_fleet_records::Refusal::SignerUnknown)
    );
    let wire: BTreeMap<String, &RawValue> = serde_json::from_slice(bytes).unwrap();
    let filed = |field: &str| {
        URL_SAFE_NO_PAD
            .decode(filing["grant"][field].as_str().unwrap())
            .unwrap()
    };
    let decoded = |field: &str| {
        let text: &str = serde_json::from_str(wire[field].get()).unwrap();
        URL_SAFE_NO_PAD.decode(text).unwrap()
    };
    assert_eq!(wire["record"].get().as_bytes(), filed("record_b64url"));
    assert_eq!(decoded("payload"), filed("payload_b64url"));
    assert_eq!(decoded("signature"), signature);
}

async fn approved_cases(operator: &Stamp, signer: &str, signature: &[u8]) -> Value {
    let f = fixture().await;
    f.handler.set_permissions_runtime(Arc::new(NameRead::Named));
    let sender = filer("plexus");
    let filing = filing("plexus", DELIVERY);
    let file = capture(&f, &sender, "consent.request", filing.clone()).await;
    let id = file["reply"]["result"]["elicitation_id"].as_str().unwrap();
    let params = approval(id, signer, signature);
    let approve = capture(&f, operator, "consent.answer", params.clone()).await;
    let result = &approve["reply"]["result"];
    assert_eq!(result["ok"], true, "{approve}");
    assert_eq!(result["alreadyAnswered"], false);
    assert_eq!(result["elicitation"]["answeredChoiceId"], "approve");
    assert!(result["elicitation"].get("presence").is_none());
    assert!(result["elicitation"]
        .get("grant_container_b64url")
        .is_none());
    let repeat = capture(&f, operator, "consent.answer", params).await;
    assert_eq!(repeat["reply"]["result"]["ok"], true);
    assert_eq!(repeat["reply"]["result"]["alreadyAnswered"], true);

    let sql = f.sql();
    let (grant_id, elicitation_id, bytes, state): (String, String, Vec<u8>, String) = sql
        .query_row(
            "SELECT grant_id, elicitation_id, container, state FROM grant_card_outbox",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap();
    assert_eq!(grant_id, GRANT_ID);
    assert_eq!(elicitation_id, id);
    assert_eq!(state, "unpublished");
    assert_container(&bytes, &filing, signer, signature);

    let get = capture(&f, &sender, "consent.get", json!({"elicitation_id":id})).await;
    let awaited = capture(
        &f,
        &sender,
        "consent.await",
        json!({"elicitation_id":id,"timeout_ms":0}),
    )
    .await;
    let answers = capture(&f, &sender, "consent.answers", json!({"since":0})).await;
    let card = &get["reply"]["result"];
    assert_eq!(card["state"], "answered");
    assert_eq!(card["answered_choice_id"], "approve");
    assert_eq!(
        card["grant_container_b64url"],
        URL_SAFE_NO_PAD.encode(&bytes)
    );
    assert_eq!(awaited["reply"]["result"], *card);
    assert_eq!(answers["reply"]["result"]["records"], json!([card]));
    json!({
        "file":file,
        "approve":approve,
        "approve-repeat":repeat,
        "requester-get":get,
        "requester-await":awaited,
        "requester-answers":answers,
    })
}

pub async fn generate() -> BTreeMap<&'static str, Vec<u8>> {
    let mut cases = serde_json::to_vec_pretty(&cases().await).unwrap();
    cases.push(b'\n');
    let mut files = BTreeMap::from([
        (
            "README.md",
            fs::read(support::corpus(CORPUS).join("README.md")).unwrap(),
        ),
        ("cases.json", cases),
    ]);
    let sums = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect::<String>();
    files.insert("SHA256SUMS", sums.into_bytes());
    files
}
