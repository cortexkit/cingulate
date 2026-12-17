#[allow(dead_code)]
#[path = "grant_secrets_input.rs"]
mod inputs;

use std::{collections::BTreeMap, sync::Arc};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_grant::GrantInput;
use ck_cingulate::Stamp;
use cortexkit_fleet_records::Record;
use serde_json::{json, Value};
use subc_client_rs::HandlerOutcome;

use crate::{grant_card, grant_card_v2, watch_pending};
use grant_card::{capture, refused, DELIVERY, FEATURE};
use grant_card_v2::{assert_all_issuers, sign_scalar, statement_v22, GROUPS_FEATURE};
use watch_pending::Watch;

pub(super) const CORPUS: &str = "grant-card-secrets-v1";
pub(super) const SECRETS_FEATURE: &str = "grant-card-secrets";

pub(super) fn simple_filing() -> Value {
    let (record, payload) = statement_v22(inputs::agent_secret());
    grant_card::encode(record, &payload)
}

pub(super) fn grouped_filing() -> Value {
    let (record, payload) = statement_v22(inputs::grouped());
    grant_card::encode(record, &payload)
}

pub(super) async fn generate() -> BTreeMap<&'static str, Vec<u8>> {
    let mut cases = Vec::new();
    for (name, input) in inputs::served() {
        for (route, operator, scalar) in [
            ("paired-phone", grant_card::phone(), [7; 32]),
            ("paired-desktop", grant_card::paired_desktop(), [9; 32]),
            ("local-desktop", grant_card::desktop(), [8; 32]),
        ] {
            cases.push(scenario(name, route, &operator, scalar, input.clone()).await);
        }
    }
    let corpus = json!({"kind":CORPUS,"cases":cases});
    assert_all_issuers(&corpus);
    grant_card::vector_files(CORPUS, corpus)
}

async fn scenario(
    name: &str,
    route: &str,
    operator: &Stamp,
    scalar: [u8; 32],
    input: GrantInput,
) -> Value {
    let f = grant_card::fixture().await;
    if name == "local-program-destination-only" {
        f.handler
            .set_permissions_runtime(Arc::new(grant_card::NameRead::Named));
    }
    f.pin_store_instance(watch_pending::INSTANCE);
    let requester = grant_card::filer("claustrum");
    let (record, payload) = statement_v22(input);
    let (signer, public_key, signature) = sign_scalar(&Record::Grant(record.clone()), scalar);
    let filing = grant_card::encode(record, &payload);

    let features = json!([FEATURE, SECRETS_FEATURE]);
    let old_features = json!([FEATURE, GROUPS_FEATURE]);
    let current = json!({"clientFeatures":features});
    let old = json!({"clientFeatures":old_features});
    let mut watch = Watch::open(&f.handler, operator, current.clone());
    let mut old_watch = Watch::open(&f.handler, operator, old.clone());
    let reread = watch.next_value().await;
    let old_reread = old_watch.next_value().await;
    assert_eq!(reread, json!({"type":"reread"}));
    assert_eq!(old_reread, reread);

    let file = capture(&f, &requester, "consent.request", filing.clone()).await;
    let id = file["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{name} filing: {file}"));
    let get = capture(
        &f,
        operator,
        "consent.get",
        json!({"elicitationId":id,"clientFeatures":features}),
    )
    .await;
    let card = &get["reply"]["result"];
    assert_eq!(card["default"], "decline");
    assert_eq!(card["onExpiry"], "deny");
    let changed = watch.next_value().await;
    assert_eq!(changed["type"], "changed");
    assert_eq!(changed["card"], *card);
    check_card(name, &card["grant"]["card"]);
    let list = capture(&f, operator, "consent.list_pending", current.clone()).await;
    assert_eq!(list["reply"]["result"]["records"], json!([card]));

    let old_list = capture(
        &f,
        operator,
        "consent.list_pending",
        json!({"clientFeatures":old_features,"if_revision":list["reply"]["result"]["revision"]}),
    )
    .await;
    assert_eq!(old_list["reply"]["result"]["records"], json!([]));
    assert_ne!(
        old_list["reply"]["result"]["revision"],
        list["reply"]["result"]["revision"]
    );
    let old_get = capture(
        &f,
        operator,
        "consent.get",
        json!({"elicitationId":id,"clientFeatures":old_features}),
    )
    .await;
    refused(&old_get, "elicitation_not_found", "not found");
    let mut approval = grant_card::approval(id, &signer, &signature);
    approval["clientFeatures"] = old_features;
    let old_answer = capture(&f, operator, "consent.answer", approval.clone()).await;
    refused(&old_answer, "elicitation_grant_card_required", "");
    assert_eq!(f.stored_record(id).state, cingulate_store::State::Pending);

    approval["clientFeatures"] = features.clone();
    let approve = capture(&f, operator, "consent.answer", approval).await;
    assert_eq!(approve["reply"]["result"]["ok"], true, "{approve}");
    assert_eq!(
        approve["reply"]["result"]["elicitation"]["answeredChoiceId"],
        "approve"
    );
    assert!(approve["reply"]["result"]["elicitation"]
        .get("grant_container_b64url")
        .is_none());
    let requester_get = capture(&f, &requester, "consent.get", json!({"elicitation_id":id})).await;
    let container = URL_SAFE_NO_PAD
        .decode(
            requester_get["reply"]["result"]["grant_container_b64url"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    grant_card::assert_container(&container, &filing, &signer, &signature);

    // A later visible card proves that the old watch advanced without emitting
    // either a change or an ID for the automation/secret card.
    let (record, payload) = grant_card::corrected_statement("plexus", DELIVERY);
    let later = capture(
        &f,
        &grant_card::filer("plexus"),
        "consent.request",
        grant_card::encode(record, &payload),
    )
    .await;
    let old_changed = old_watch.next_value().await;
    assert_eq!(old_changed["type"], "changed");
    assert_eq!(
        old_changed["card"]["elicitationId"],
        later["reply"]["result"]["elicitation_id"]
    );
    for stream in [watch, old_watch] {
        stream.unsubscribe();
        assert!(matches!(stream.outcome().await, HandlerOutcome::Streamed));
    }

    let decline = decline(operator, &requester, filing, &features).await;
    json!({
        "case": name, "approver": route, "requester": "reserved:claustrum",
        "signer_public_key_sec1_b64url":public_key,
        "file":file,"get":get,"list":list,
        "watch":{"params":current,"items":[reread,changed]},
        "old_reader":{"list":old_list,"get":old_get,"answer":old_answer,
            "watch":{"params":old,"items":[old_reread,old_changed],"later_v1_filing":later}},
        "approve":approve,"requester_get":requester_get,"decline":decline,
    })
}

async fn decline(operator: &Stamp, requester: &Stamp, filing: Value, features: &Value) -> Value {
    let f = grant_card::fixture().await;
    f.pin_store_instance(watch_pending::INSTANCE);
    let file = capture(&f, requester, "consent.request", filing).await;
    let id = file["reply"]["result"]["elicitation_id"].as_str().unwrap();
    let answer = capture(
        &f,
        operator,
        "consent.answer",
        json!({"elicitationId":id,"clientFeatures":features,"choiceId":"decline"}),
    )
    .await;
    assert_eq!(answer["reply"]["result"]["ok"], true);
    let get = capture(&f, requester, "consent.get", json!({"elicitation_id":id})).await;
    assert_eq!(get["reply"]["result"]["answered_choice_id"], "decline");
    assert!(get["reply"]["result"]
        .get("grant_container_b64url")
        .is_none());
    json!({"file":file,"answer":answer,"requester_get":get})
}

fn check_card(case: &str, rendered: &Value) {
    assert_eq!(rendered["expert"]["issuer"], "claustrum");
    let row = &rendered["rows"][0];
    match case {
        "flow-api-key" => assert_eq!(row["methods"], json!(["GET", "POST"])),
        "flow-site-login" => {
            assert!(row.get("methods").is_none());
            assert_eq!(row["subject"]["destination"]["kind"], "site_login");
        }
        "agent-secret" | "agent-secret-head-only" | "agent-secret-with-workers" => {
            assert!(row["holder"].get("flow").is_none());
            assert_eq!(
                row["holder"]["workers"],
                case == "agent-secret-with-workers"
            );
            assert_eq!(row["subject"]["name"], "Secret github-token");
            if case == "agent-secret-head-only" {
                assert_eq!(rendered["expires_at_ms"], inputs::HEAD_ONLY_EXPIRY);
            } else {
                assert!(rendered["expires_at_ms"].is_null());
            }
        }
        "local-program" | "local-program-destination-only" => {
            let (name, source) = if case == "local-program" {
                ("Unknown computer ‹10000000›", "unknown")
            } else {
                let destination = &row["subject"]["destination"]["machine_id"];
                assert!(rendered["computers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|computer| computer["machine_id"] != *destination));
                assert!(row["holder"].get("flow").is_none());
                ("Travel computer", "paired")
            };
            assert_eq!(
                row["subject"]["destination_computer"],
                json!({"name":name,"name_source":source})
            );
            assert_eq!(
                row["subject"]["destination_line"],
                format!("Used by sudo on {name}")
            );
        }
        "version-upgrade" => {
            assert_eq!(row["holder"]["flow"]["version"], 8);
            assert_eq!(rendered["replaces"], json!(["13".repeat(16)]));
        }
        _ => unreachable!("unknown case: {case}"),
    }
}
