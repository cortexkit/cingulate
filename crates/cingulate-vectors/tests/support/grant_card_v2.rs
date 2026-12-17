#[path = "grant_payload_v2.rs"]
mod inputs;

use std::{collections::BTreeMap, sync::Arc};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_grant::{GrantInput, GrantPayload};
use ck_cingulate::Stamp;
use cortexkit_fleet_records::{fingerprint, signing_input, Computers, Grant, Record, Signer};
use p256::ecdsa::{
    signature::{Signer as _, Verifier as _},
    Signature, SigningKey,
};
use serde_json::{json, Value};
use subc_client_rs::HandlerOutcome;

use crate::{grant_card, support::Fixture, watch_pending::Watch};
use grant_card::{capture, refused, DELIVERY, FEATURE};

pub const CORPUS: &str = "grant-card-v2";
pub const CORPUS_VAULT: &str = "grant-card-v2.1";
pub const CORPUS_V22: &str = "grant-card-v2.2";
pub const CORPUS_V23: &str = "grant-card-v2.3";
pub const GROUPS_FEATURE: &str = "grant-card-groups";

pub fn use_groups() -> Value {
    let (record, payload) = statement(inputs::use_groups());
    grant_card::encode(record, &payload)
}

fn statement(input: GrantInput) -> (Grant, GrantPayload) {
    let payload = GrantPayload::encode(input, inputs::ISSUED as i64).unwrap();
    let grant = Grant {
        id: payload.grant_id().into(),
        fleet_id: "12".repeat(16),
        issuer: inputs::LOCAL.into(),
        computers: Computers::Listed(payload.computers().to_vec()),
        payload_digest: payload.payload_digest(),
        issued_at_ms: inputs::ISSUED,
        deliver_until_ms: DELIVERY,
    };
    (grant, payload)
}

fn assert_issuer(record: &Grant, payload: &GrantPayload) {
    assert_eq!(
        record.issuer,
        payload.issuer(),
        "record issuer must equal payload issuer"
    );
}

pub(super) fn statement_v22(input: GrantInput) -> (Grant, GrantPayload) {
    let issuer = input.issuer.clone();
    let (mut record, payload) = statement(input);
    record.issuer = issuer;
    assert_issuer(&record, &payload);
    (record, payload)
}

pub async fn generate() -> BTreeMap<&'static str, Vec<u8>> {
    generate_for(CORPUS, false).await
}

pub async fn generate_vault() -> BTreeMap<&'static str, Vec<u8>> {
    generate_for(CORPUS_VAULT, true).await
}

async fn generate_for(corpus: &'static str, vault: bool) -> BTreeMap<&'static str, Vec<u8>> {
    let mut cases = Vec::new();
    for (name, input, on_phone) in if vault {
        [
            ("keep-existing-37-rows", inputs::keep_existing_vault(), true),
            ("use-mixed", inputs::mixed_vault(), false),
            ("use-one-repository", inputs::use_groups_vault(), false),
        ]
    } else {
        [
            ("keep-existing-37-rows", inputs::keep_existing(), true),
            ("use-mixed", inputs::mixed(), false),
            ("use-one-repository", inputs::use_groups(), false),
        ]
    } {
        cases.push(case_for(name, input, on_phone, vault).await);
    }
    grant_card::vector_files(corpus, json!({"kind": corpus, "cases": cases}))
}

async fn case_for(name: &str, input: GrantInput, on_phone: bool, vault: bool) -> Value {
    case_for_with(statement, name, input, on_phone, vault, false).await
}

async fn case_for_v22(name: &str, input: GrantInput, on_phone: bool) -> Value {
    case_for_with(statement_v22, name, input, on_phone, true, false).await
}

async fn case_for_with(
    make_statement: fn(GrantInput) -> (Grant, GrantPayload),
    name: &str,
    input: GrantInput,
    on_phone: bool,
    vault: bool,
    correct_legacy: bool,
) -> Value {
    let f = grant_card::fixture().await;
    f.pin_store_instance(crate::watch_pending::INSTANCE);
    let requester = grant_card::filer(&input.issuer);
    let approver = if on_phone {
        grant_card::phone()
    } else {
        grant_card::desktop()
    };
    let (record, payload) = make_statement(input);
    let (signer, public_key, signature) = sign(&Record::Grant(record.clone()), on_phone);
    let filing = grant_card::encode(record, &payload);

    let current = json!({"clientFeatures":[FEATURE, GROUPS_FEATURE]});
    let old = json!({"clientFeatures":[FEATURE]});
    let mut visible_watch = Watch::open(&f.handler, &approver, current.clone());
    let mut old_watch = Watch::open(&f.handler, &approver, old.clone());
    let reread = visible_watch.next_value().await;
    assert_eq!(reread, json!({"type":"reread"}));
    let old_reread = old_watch.next_value().await;
    assert_eq!(old_reread, reread);

    let file = capture(&f, &requester, "consent.request", filing.clone()).await;
    let id = file["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("filing {name}: {}", file["reply"]));
    let changed = visible_watch.next_value().await;
    assert_eq!(changed["type"], "changed");
    visible_watch.unsubscribe();
    assert!(matches!(
        visible_watch.outcome().await,
        HandlerOutcome::Streamed
    ));

    let get = capture(
        &f,
        &approver,
        "consent.get",
        json!({
            "elicitationId":id, "clientFeatures":current["clientFeatures"]
        }),
    )
    .await;
    let card = &get["reply"]["result"];
    assert_eq!(changed["card"], *card);
    assert_eq!(card["default"], "decline");
    assert_eq!(card["onExpiry"], "deny");
    let rendered = &card["grant"]["card"];
    let first = &rendered["rows"][0];
    assert_eq!(
        first["groups"],
        json!([
            {"label":"Change","effect":"change"},
            {"label":"Read","effect":"read"},
            {"label":"Send","effect":"send"}
        ])
    );
    if vault {
        assert_eq!(
            rendered["expert"]["rows"][0]["groups"][1],
            json!({
                "id":"github.group.read", "digest": inputs::VAULT_GROUP_READ_DIGEST
            })
        );
    } else {
        assert_eq!(
            rendered["expert"]["rows"][0]["groups"][1],
            json!({
                "id":"github.group.read", "digest":"11".repeat(32)
            })
        );
    }
    check_card_for(name, rendered, vault);

    let list = capture(&f, &approver, "consent.list_pending", current.clone()).await;
    assert_eq!(list["reply"]["result"]["records"], json!([card]));
    let revision = &list["reply"]["result"]["revision"];
    let old_exchanges = old_reader(&f, &approver, id, revision, &signer, &signature).await;

    let mut answer_params = grant_card::approval(id, &signer, &signature);
    answer_params["clientFeatures"] = current["clientFeatures"].clone();
    let approve = capture(&f, &approver, "consent.answer", answer_params).await;
    assert_eq!(approve["reply"]["result"]["ok"], true, "{approve}");
    assert_eq!(
        approve["reply"]["result"]["elicitation"]["answeredChoiceId"],
        "approve"
    );
    assert!(approve["reply"]["result"]["elicitation"]
        .get("grant_container_b64url")
        .is_none());

    let requester_get = capture(&f, &requester, "consent.get", json!({"elicitation_id":id})).await;
    assert_eq!(
        requester_get["reply"]["result"]["answered_choice_id"],
        "approve"
    );
    let bytes = URL_SAFE_NO_PAD
        .decode(
            requester_get["reply"]["result"]["grant_container_b64url"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    grant_card::assert_container(&bytes, &filing, &signer, &signature);

    // Observing a later v1 card proves the old watch advanced past the v2 card.
    let legacy_file = capture(
        &f,
        &grant_card::filer("plexus"),
        "consent.request",
        if correct_legacy {
            let (record, payload) = grant_card::corrected_statement("plexus", DELIVERY);
            grant_card::encode(record, &payload)
        } else {
            grant_card::filing("plexus", DELIVERY)
        },
    )
    .await;
    let old_changed = old_watch.next_value().await;
    assert_eq!(old_changed["type"], "changed");
    assert_eq!(
        old_changed["card"]["elicitationId"],
        legacy_file["reply"]["result"]["elicitation_id"]
    );
    old_watch.unsubscribe();
    assert!(matches!(
        old_watch.outcome().await,
        HandlerOutcome::Streamed
    ));

    json!({
        "case": name, "requester": format!("reserved:{}", payload.issuer()),
        "approver": if on_phone { "paired phone" } else { "local desktop" },
        "signer_public_key_sec1_b64url": public_key,
        "file":file, "get":get, "list":list,
        "watch":{"params":current,"items":[reread,changed]},
        "old_reader":old_exchanges,
        "old_watch":{"params":old,"items":[old_reread,old_changed],"later_v1_filing":legacy_file},
        "approve":approve, "requester_get":requester_get,
    })
}

fn check_card_for(name: &str, card: &Value, vault: bool) {
    let rows = card["rows"].as_array().unwrap();
    let expert = card["expert"]["rows"].as_array().unwrap();
    match name {
        "keep-existing-37-rows" => {
            assert_eq!(card["decision"], "keep_existing");
            assert_eq!(rows.len(), 37);
            assert!(rows
                .iter()
                .all(|row| row["groups"].as_array().unwrap().len() == 3));
            assert!(expert.iter().all(|row| row["actions"] == json!([])));
        }
        "use-mixed" => {
            assert_eq!(card["decision"], "use");
            if vault {
                assert_eq!(
                    rows[0]["reads"],
                    json!(["Read", inputs::VAULT_ACTION_LABEL])
                );
                assert_eq!(rows[1]["reads"], json!([inputs::VAULT_ACTION_LABEL]));
            } else {
                assert_eq!(rows[0]["reads"], json!(["Read", "Read check runs"]));
                assert_eq!(rows[1]["reads"], json!(["Read check runs"]));
            }
            assert!(rows[1].get("groups").is_none());
            assert!(expert[1].get("groups").is_none());
        }
        "use-one-repository" => {
            assert_eq!(card["decision"], "use");
            assert!(card["expires_at_ms"].is_null());
            assert_eq!(rows.len(), 1);
            assert_eq!(card["computers"].as_array().unwrap().len(), 1);
            assert_eq!(card["computers"][0]["machine_id"], inputs::LOCAL);
            assert_eq!(expert[0]["actions"], json!([]));
        }
        _ => unreachable!("unknown case {name}"),
    }
}

async fn old_reader(
    f: &Fixture,
    operator: &Stamp,
    id: &str,
    revision: &Value,
    signer: &str,
    signature: &[u8],
) -> Value {
    let list = capture(
        f,
        operator,
        "consent.list_pending",
        json!({
            "clientFeatures":[FEATURE], "if_revision":revision
        }),
    )
    .await;
    assert_eq!(list["reply"]["result"]["records"], json!([]), "{list}");
    assert_ne!(list["reply"]["result"]["revision"], *revision);
    let groups_only = capture(
        f,
        operator,
        "consent.list_pending",
        json!({
            "clientFeatures":[GROUPS_FEATURE], "if_revision":revision
        }),
    )
    .await;
    assert_eq!(groups_only["reply"]["result"]["records"], json!([]));
    let get = capture(f, operator, "consent.get", grant_card::get(id)).await;
    refused(&get, "elicitation_not_found", "not found");
    let answer = capture(
        f,
        operator,
        "consent.answer",
        grant_card::approval(id, signer, signature),
    )
    .await;
    refused(&answer, "elicitation_grant_card_required", "grant-card");
    assert_eq!(f.stored_record(id).state, cingulate_store::State::Pending);
    json!({"list":list, "groups_feature_only_list":groups_only, "get":get, "answer":answer})
}

pub(super) fn sign(record: &Record, on_phone: bool) -> (String, String, Vec<u8>) {
    let scalar = if on_phone { [7; 32] } else { [8; 32] };
    sign_scalar(record, scalar)
}

pub(super) fn sign_scalar(record: &Record, scalar: [u8; 32]) -> (String, String, Vec<u8>) {
    let key = SigningKey::from_slice(&scalar).unwrap();
    let public = key.verifying_key().to_encoded_point(false);
    let public = public.as_bytes();
    let id = fingerprint(public);
    let signer = Signer::Device {
        fingerprint: id.clone(),
    };
    let input = signing_input(record, &signer);
    let signature: Signature = key.sign(&input);
    let signature = signature.normalize_s().unwrap_or(signature);
    key.verifying_key().verify(&input, &signature).unwrap();
    (
        id,
        URL_SAFE_NO_PAD.encode(public),
        signature.to_der().as_bytes().to_vec(),
    )
}

fn v2_filing() -> (Grant, GrantPayload, Value) {
    let (record, payload) = statement_v22(inputs::use_groups_vault());
    let filing = grant_card::encode(record.clone(), &payload);
    (record, payload, filing)
}

fn v1_filing_parts() -> (Grant, GrantPayload) {
    grant_card::corrected_statement("plexus", DELIVERY)
}

fn v1_filing() -> Value {
    let (record, payload) = v1_filing_parts();
    let mut filing = grant_card::encode(record, &payload);
    filing["requester_ref"] = json!("notes-setup-1");
    filing["dedup_key"] = json!("notes-setup");
    filing["expires_in_ms"] = json!(60_000);
    filing
}

fn v2_operator_get(id: &str) -> Value {
    json!({"elicitationId": id, "clientFeatures": [FEATURE, GROUPS_FEATURE]})
}

fn v2_approve_params(id: &str, signer: &str, signature: &[u8]) -> Value {
    let mut params = grant_card::approval(id, signer, signature);
    params["clientFeatures"] = json!([FEATURE, GROUPS_FEATURE]);
    params
}

fn v2_decline_params(id: &str) -> Value {
    let mut params = v2_operator_get(id);
    params["choiceId"] = json!("decline");
    params
}

fn v1_synthetic(signer_hex: &str) -> Vec<u8> {
    if signer_hex.starts_with("56") {
        grant_card::p256_shape()
    } else {
        vec![0xA5; 256]
    }
}

async fn v2_approve_recovery(route: &str, approver: Stamp, scalar: [u8; 32]) -> Value {
    let f = grant_card::fixture().await;
    let requester = grant_card::filer("claustrum");
    let (record, _, filing) = v2_filing();
    let (signer, public_key, signature) = sign_scalar(&Record::Grant(record), scalar);
    let file = capture(&f, &requester, "consent.request", filing.clone()).await;
    let id = file["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("v2 approve {route} filing failed: {}", file["reply"]))
        .to_owned();
    let pending = capture(&f, &approver, "consent.get", v2_operator_get(&id)).await;
    assert_eq!(
        pending["reply"]["result"]["state"], "pending",
        "{route} pending"
    );
    assert_eq!(pending["reply"]["result"]["default"], "decline");
    let answer_params = v2_approve_params(&id, &signer, &signature);
    let answer = capture(&f, &approver, "consent.answer", answer_params.clone()).await;
    assert_eq!(answer["reply"]["result"]["ok"], true, "{answer}");
    assert_eq!(answer["reply"]["result"]["alreadyAnswered"], false);
    assert_eq!(
        answer["reply"]["result"]["elicitation"]["answeredChoiceId"],
        "approve"
    );
    let answered = capture(&f, &approver, "consent.get", v2_operator_get(&id)).await;
    assert_eq!(answered["reply"]["result"]["state"], "answered");
    assert_eq!(answered["reply"]["result"]["answeredChoiceId"], "approve");
    let retry = capture(&f, &approver, "consent.answer", answer_params).await;
    let retry_result = &retry["reply"]["result"];
    assert!(
        (retry_result["ok"] == true && retry_result["alreadyAnswered"] == true)
            || (retry_result["ok"] == false && retry_result["code"] == "conflict"),
        "v2 approve {route} identical retry must be alreadyAnswered or conflict: {retry}"
    );
    let conflict = capture(&f, &approver, "consent.answer", v2_decline_params(&id)).await;
    assert_eq!(conflict["reply"]["result"]["ok"], false, "{conflict}");
    assert_eq!(conflict["reply"]["result"]["code"], "conflict");
    assert_eq!(
        conflict["reply"]["result"]["elicitation"]["answeredChoiceId"],
        "approve"
    );
    let requester_get = capture(&f, &requester, "consent.get", json!({"elicitation_id": id})).await;
    assert_eq!(requester_get["reply"]["result"]["state"], "answered");
    assert_eq!(
        requester_get["reply"]["result"]["answered_choice_id"],
        "approve"
    );
    let bytes = URL_SAFE_NO_PAD
        .decode(
            requester_get["reply"]["result"]["grant_container_b64url"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    grant_card::assert_container(&bytes, &filing, &signer, &signature);
    json!({
        "case": format!("v2-use-one-repository-{route}-approve"),
        "version": "v2",
        "card": "use-one-repository",
        "approver": route,
        "signer_public_key_sec1_b64url": public_key,
        "signer": signer,
        "file": file,
        "operator_get_pending": pending,
        "answer": answer,
        "operator_get_answered": answered,
        "approve_retry": retry,
        "conflict_decline_after_approve": conflict,
        "requester_get": requester_get,
    })
}

async fn v2_decline_recovery(route: &str, approver: Stamp, scalar: [u8; 32]) -> Value {
    let f = grant_card::fixture().await;
    let requester = grant_card::filer("claustrum");
    let (record, _, filing) = v2_filing();
    let (signer, public_key, signature) = sign_scalar(&Record::Grant(record), scalar);
    let file = capture(&f, &requester, "consent.request", filing.clone()).await;
    let id = file["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("v2 decline {route} filing failed: {}", file["reply"]))
        .to_owned();
    let pending = capture(&f, &approver, "consent.get", v2_operator_get(&id)).await;
    assert_eq!(
        pending["reply"]["result"]["state"], "pending",
        "{route} pending"
    );
    let answer = capture(&f, &approver, "consent.answer", v2_decline_params(&id)).await;
    assert_eq!(answer["reply"]["result"]["ok"], true, "{answer}");
    assert_eq!(
        answer["reply"]["result"]["elicitation"]["answeredChoiceId"],
        "decline"
    );
    let answered = capture(&f, &approver, "consent.get", v2_operator_get(&id)).await;
    assert_eq!(answered["reply"]["result"]["state"], "answered");
    assert_eq!(answered["reply"]["result"]["answeredChoiceId"], "decline");
    let conflict = capture(
        &f,
        &approver,
        "consent.answer",
        v2_approve_params(&id, &signer, &signature),
    )
    .await;
    assert_eq!(conflict["reply"]["result"]["ok"], false, "{conflict}");
    assert_eq!(conflict["reply"]["result"]["code"], "conflict");
    assert_eq!(
        conflict["reply"]["result"]["elicitation"]["answeredChoiceId"],
        "decline"
    );
    let requester_get = capture(&f, &requester, "consent.get", json!({"elicitation_id": id})).await;
    assert_eq!(requester_get["reply"]["result"]["state"], "answered");
    assert_eq!(
        requester_get["reply"]["result"]["answered_choice_id"],
        "decline"
    );
    assert!(
        requester_get["reply"]["result"]
            .get("grant_container_b64url")
            .is_none(),
        "{requester_get}"
    );
    json!({
        "case": format!("v2-use-one-repository-{route}-decline"),
        "version": "v2",
        "card": "use-one-repository",
        "approver": route,
        "signer_public_key_sec1_b64url": public_key,
        "signer": signer,
        "file": file,
        "operator_get_pending": pending,
        "answer": answer,
        "operator_get_answered": answered,
        "conflict_approve_after_decline": conflict,
        "requester_get": requester_get,
    })
}

async fn v1_approve_recovery(route: &str, approver: Stamp, signer: &str) -> Value {
    let f = grant_card::fixture().await;
    f.handler
        .set_permissions_runtime(Arc::new(grant_card::NameRead::Named));
    let requester = grant_card::filer("plexus");
    let filing = v1_filing();
    let signature = v1_synthetic(signer);
    let file = capture(&f, &requester, "consent.request", filing.clone()).await;
    let id = file["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("v1 approve {route} filing failed: {}", file["reply"]))
        .to_owned();
    let pending = capture(&f, &approver, "consent.get", grant_card::get(&id)).await;
    assert_eq!(
        pending["reply"]["result"]["state"], "pending",
        "{route} pending"
    );
    let answer_params = grant_card::approval(&id, signer, &signature);
    let answer = capture(&f, &approver, "consent.answer", answer_params.clone()).await;
    assert_eq!(answer["reply"]["result"]["ok"], true, "{answer}");
    assert_eq!(answer["reply"]["result"]["alreadyAnswered"], false);
    assert_eq!(
        answer["reply"]["result"]["elicitation"]["answeredChoiceId"],
        "approve"
    );
    let answered = capture(&f, &approver, "consent.get", grant_card::get(&id)).await;
    assert_eq!(answered["reply"]["result"]["state"], "answered");
    assert_eq!(answered["reply"]["result"]["answeredChoiceId"], "approve");
    let retry = capture(&f, &approver, "consent.answer", answer_params).await;
    let retry_result = &retry["reply"]["result"];
    assert!(
        (retry_result["ok"] == true && retry_result["alreadyAnswered"] == true)
            || (retry_result["ok"] == false && retry_result["code"] == "conflict"),
        "v1 approve {route} identical retry must be alreadyAnswered or conflict: {retry}"
    );
    let mut decline_params = grant_card::get(&id);
    decline_params["choiceId"] = json!("decline");
    let conflict = capture(&f, &approver, "consent.answer", decline_params).await;
    assert_eq!(conflict["reply"]["result"]["ok"], false, "{conflict}");
    assert_eq!(conflict["reply"]["result"]["code"], "conflict");
    assert_eq!(
        conflict["reply"]["result"]["elicitation"]["answeredChoiceId"],
        "approve"
    );
    let requester_get = capture(&f, &requester, "consent.get", json!({"elicitation_id": id})).await;
    assert_eq!(requester_get["reply"]["result"]["state"], "answered");
    assert_eq!(
        requester_get["reply"]["result"]["answered_choice_id"],
        "approve"
    );
    let bytes = URL_SAFE_NO_PAD
        .decode(
            requester_get["reply"]["result"]["grant_container_b64url"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    grant_card::assert_container(&bytes, &filing, signer, &signature);
    json!({
        "case": format!("v1-main-{route}-approve"),
        "version": "v1",
        "card": "main",
        "approver": route,
        "signer": signer,
        "file": file,
        "operator_get_pending": pending,
        "answer": answer,
        "operator_get_answered": answered,
        "approve_retry": retry,
        "conflict_decline_after_approve": conflict,
        "requester_get": requester_get,
    })
}

async fn v1_decline_recovery(route: &str, approver: Stamp, signer: &str) -> Value {
    let f = grant_card::fixture().await;
    f.handler
        .set_permissions_runtime(Arc::new(grant_card::NameRead::Named));
    let requester = grant_card::filer("plexus");
    let filing = v1_filing();
    let signature = v1_synthetic(signer);
    let file = capture(&f, &requester, "consent.request", filing.clone()).await;
    let id = file["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("v1 decline {route} filing failed: {}", file["reply"]))
        .to_owned();
    let pending = capture(&f, &approver, "consent.get", grant_card::get(&id)).await;
    assert_eq!(
        pending["reply"]["result"]["state"], "pending",
        "{route} pending"
    );
    let mut decline_params = grant_card::get(&id);
    decline_params["choiceId"] = json!("decline");
    let answer = capture(&f, &approver, "consent.answer", decline_params).await;
    assert_eq!(answer["reply"]["result"]["ok"], true, "{answer}");
    assert_eq!(
        answer["reply"]["result"]["elicitation"]["answeredChoiceId"],
        "decline"
    );
    let answered = capture(&f, &approver, "consent.get", grant_card::get(&id)).await;
    assert_eq!(answered["reply"]["result"]["state"], "answered");
    assert_eq!(answered["reply"]["result"]["answeredChoiceId"], "decline");
    let conflict = capture(
        &f,
        &approver,
        "consent.answer",
        grant_card::approval(&id, signer, &signature),
    )
    .await;
    assert_eq!(conflict["reply"]["result"]["ok"], false, "{conflict}");
    assert_eq!(conflict["reply"]["result"]["code"], "conflict");
    assert_eq!(
        conflict["reply"]["result"]["elicitation"]["answeredChoiceId"],
        "decline"
    );
    let requester_get = capture(&f, &requester, "consent.get", json!({"elicitation_id": id})).await;
    assert_eq!(requester_get["reply"]["result"]["state"], "answered");
    assert_eq!(
        requester_get["reply"]["result"]["answered_choice_id"],
        "decline"
    );
    assert!(
        requester_get["reply"]["result"]
            .get("grant_container_b64url")
            .is_none(),
        "{requester_get}"
    );
    json!({
        "case": format!("v1-main-{route}-decline"),
        "version": "v1",
        "card": "main",
        "approver": route,
        "signer": signer,
        "file": file,
        "operator_get_pending": pending,
        "answer": answer,
        "operator_get_answered": answered,
        "conflict_approve_after_decline": conflict,
        "requester_get": requester_get,
    })
}

async fn vault_cases() -> Vec<Value> {
    let mut cases = Vec::new();
    for (name, input, on_phone) in [
        ("keep-existing-37-rows", inputs::keep_existing_vault(), true),
        ("use-mixed", inputs::mixed_vault(), false),
        ("use-one-repository", inputs::use_groups_vault(), false),
    ] {
        cases.push(case_for_v22(name, input, on_phone).await);
    }
    cases
}

async fn recovery_cases() -> Vec<Value> {
    let paired = grant_card::paired_desktop();
    let local = grant_card::desktop();
    vec![
        v2_approve_recovery("paired-desktop", paired.clone(), [9; 32]).await,
        v2_decline_recovery("paired-desktop", paired.clone(), [9; 32]).await,
        v2_approve_recovery("local-desktop", local.clone(), [8; 32]).await,
        v2_decline_recovery("local-desktop", local.clone(), [8; 32]).await,
        v1_approve_recovery("paired-desktop", paired.clone(), &"56".repeat(32)).await,
        v1_decline_recovery("paired-desktop", paired, &"56".repeat(32)).await,
        v1_approve_recovery("local-desktop", local.clone(), &"67".repeat(32)).await,
        v1_decline_recovery("local-desktop", local, &"67".repeat(32)).await,
    ]
}

pub async fn generate_v22() -> BTreeMap<&'static str, Vec<u8>> {
    let mut cases = vault_cases().await;
    cases.extend(recovery_cases().await);
    grant_card::vector_files(CORPUS_V22, json!({"kind": CORPUS_V22, "cases": cases}))
}

async fn lifetime_cases() -> Vec<Value> {
    let f = grant_card::fixture().await;
    let requester = grant_card::filer("claustrum");
    let operator = grant_card::desktop();
    let (_, _, mut filing) = v2_filing();
    filing["dedup_key"] = json!("lifetime-use-one-repository");
    let now = grant_card::NOW;
    let first = capture(&f, &requester, "consent.request", filing.clone()).await;
    let id = first["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("initial filing: {first}"));
    let get = capture(&f, &operator, "consent.get", v2_operator_get(id)).await;
    assert_eq!(get["reply"]["result"]["expiresAtMs"], DELIVERY, "{get}");

    let later = now + 1_000;
    f.clock.set(later as i64);
    let refresh = capture(&f, &requester, "consent.request", filing.clone()).await;
    assert_eq!(
        refresh["reply"]["result"]["elicitation_id"], id,
        "{refresh}"
    );
    let refresh_get = capture(&f, &operator, "consent.get", v2_operator_get(id)).await;
    assert_eq!(
        refresh_get["reply"]["result"]["expiresAtMs"], DELIVERY,
        "{refresh_get}"
    );

    let mut past_filing = filing.clone();
    past_filing["expires_in_ms"] = json!(DELIVERY - later + 1);
    let past = capture(&f, &requester, "consent.request", past_filing).await;
    refused(
        &past,
        "elicitation_invalid_request",
        "expires_in_ms: card expiry exceeds deliver_until_ms",
    );
    let past_get = capture(&f, &operator, "consent.get", v2_operator_get(id)).await;
    assert_eq!(
        past_get["reply"]["result"], refresh_get["reply"]["result"],
        "{past_get}"
    );

    filing["expires_in_ms"] = json!(300_000);
    let within = capture(&f, &requester, "consent.request", filing).await;
    assert_eq!(within["reply"]["result"]["elicitation_id"], id, "{within}");
    let within_get = capture(&f, &operator, "consent.get", v2_operator_get(id)).await;
    assert_eq!(
        within_get["reply"]["result"]["expiresAtMs"],
        later + 300_000,
        "{within_get}"
    );

    vec![
        json!({"case":"lifetime-omitted", "now_ms":now, "file":first, "get":get}),
        json!({"case":"refresh-omitted", "now_ms":later, "file":refresh, "get":refresh_get}),
        json!({"case":"refresh-past-delivery", "now_ms":later, "file":past, "get":past_get}),
        json!({"case":"refresh-within-delivery", "now_ms":later, "file":within, "get":within_get}),
    ]
}

pub(super) fn assert_all_issuers(value: &Value) {
    match value {
        Value::Array(values) => values.iter().for_each(assert_all_issuers),
        Value::Object(object) => {
            if let Some(record) = object.get("record_b64url") {
                let decode = |value: &Value| -> Value {
                    serde_json::from_slice(
                        &URL_SAFE_NO_PAD.decode(value.as_str().unwrap()).unwrap(),
                    )
                    .unwrap()
                };
                let record = decode(record);
                let payload = decode(object.get("payload_b64url").unwrap());
                assert!(record["issuer"].is_string() && payload["issuer"].is_string());
                assert_eq!(record["issuer"], payload["issuer"], "{value}");
            }
            object.values().for_each(assert_all_issuers);
        }
        _ => {}
    }
}

pub async fn generate_v23() -> BTreeMap<&'static str, Vec<u8>> {
    let mut cases = Vec::new();
    for (name, input, on_phone) in [
        ("keep-existing-37-rows", inputs::keep_existing_vault(), true),
        ("use-mixed", inputs::mixed_vault(), false),
        ("use-one-repository", inputs::use_groups_vault(), false),
    ] {
        cases.push(case_for_with(statement_v22, name, input, on_phone, true, true).await);
    }
    cases.extend(recovery_cases().await);
    cases.extend(lifetime_cases().await);
    let corpus = json!({"kind": CORPUS_V23, "cases": cases});
    assert_all_issuers(&corpus);
    grant_card::vector_files(CORPUS_V23, corpus)
}
