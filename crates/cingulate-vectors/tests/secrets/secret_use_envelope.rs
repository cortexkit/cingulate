use crate::secret_use;
use crate::secret_use_envelope;
use crate::support;
use crate::watch_pending;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cingulate_decode::ConsentRequest;
use secret_use::{body, decoded, encoded, filer, fixture};
use secret_use_envelope::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
};

#[tokio::test]
async fn fleet_ssh_sample_names_the_calling_agent() {
    let files = generate_fleet().await;
    let filing: Value = serde_json::from_slice(&files["local-v2-ssh-filing.json"]).unwrap();
    let statement = decoded(&filing["params"]["secret_use"]["items"][0]["statement_b64url"]);
    assert_eq!(statement["agent_id"], "agent-A");
    assert_eq!(statement["durations"], json!(["once"]));
    let get: Value = serde_json::from_slice(&files["local-v2-ssh-get.json"]).unwrap();
    assert_eq!(get["reply"]["result"]["subject"]["agentId"], "agent-A");
    assert_eq!(get["reply"]["result"]["subject"]["label"], "Cedar");
}

#[tokio::test]
async fn signed_answer_retains_exact_bytes_and_requester_fields() {
    let f = named_fixture().await;
    let sender = requester();
    let filing = body("approval");
    let id = f.request(&sender, filing.clone()).await;
    let params = answer(&id, &filing, true);
    let reply = f.ok(&operator(), "consent.answer", params.clone()).await;
    let expected_hash = format!(
        "{:x}",
        Sha256::digest(
            URL_SAFE_NO_PAD
                .decode(params["envelope_b64url"].as_str().unwrap())
                .unwrap()
        )
    );
    assert_eq!(reply["ok"], true);
    assert_eq!(
        reply["elicitation"]["secretUseAnswer"]["envelope_b64url"],
        params["envelope_b64url"]
    );
    assert_eq!(
        reply["elicitation"]["secretUseAnswer"]["signature_b64url"],
        params["signature_b64url"]
    );
    assert_eq!(
        reply["elicitation"]["secretUseAnswer"]["envelope_sha256"],
        json!(expected_hash)
    );

    let stored = f.stored_record(&id).secret_use_answer.unwrap();
    assert_eq!(
        stored.envelope_b64url.as_deref(),
        params["envelope_b64url"].as_str()
    );
    assert_eq!(
        stored.signature_b64url.as_deref(),
        params["signature_b64url"].as_str()
    );
    for (method, params) in [
        ("consent.get", json!({"elicitation_id":id})),
        ("consent.await", json!({"elicitation_id":id,"timeout_ms":0})),
    ] {
        let read = f.ok(&sender, method, params).await;
        assert_eq!(
            read["secret_use_envelope_b64url"],
            stored.envelope_b64url.as_deref().unwrap()
        );
        assert_eq!(
            read["secret_use_signature_b64url"],
            stored.signature_b64url.as_deref().unwrap()
        );
        assert!(read["secret_use_answer"].get("envelope_b64url").is_none());
        assert!(read["secret_use_answer"].get("signature_b64url").is_none());
    }
    let feed = f.ok(&sender, "consent.answers", json!({"since":0})).await;
    assert_eq!(
        feed["records"][0]["secret_use_envelope_b64url"],
        params["envelope_b64url"]
    );
    assert_eq!(
        f.ok(&operator(), "consent.answer", params).await["alreadyAnswered"],
        true
    );
}

#[tokio::test]
async fn legacy_envelope_answer_keeps_its_original_projection() {
    let f = fixture().await;
    let sender = requester();
    let filing = body("approval");
    let id = f.request(&sender, filing.clone()).await;
    let valid = answer(&id, &filing, false);
    let mut envelope = decoded(&valid["envelope_b64url"]);
    assert_eq!(envelope["device_fingerprint"], secret_use::DEVICE);
    assert_eq!(envelope["grant_expires_at_ms"], 0);
    for wrong_fingerprint in ["22".repeat(16), "11".repeat(32)] {
        let mut params = valid.clone();
        envelope["device_fingerprint"] = json!(wrong_fingerprint);
        params["envelope_b64url"] = encoded(&envelope);
        assert!(f.call(&operator(), "consent.answer", params).await.is_err());
        assert_eq!(f.stored_record(&id).state, cingulate_store::State::Pending);
    }
    f.ok(&operator(), "consent.answer", valid).await;
    let stored = f.stored_record(&id).secret_use_answer.unwrap();
    assert_eq!(stored.envelope_b64url, None);
    assert_eq!(stored.signature_b64url, None);
    let read = f
        .ok(&sender, "consent.get", json!({"elicitation_id":id}))
        .await;
    assert!(read.get("secret_use_envelope_b64url").is_none());
    assert!(read.get("secret_use_signature_b64url").is_none());
}

#[tokio::test]
async fn fleet_envelope_refuses_pairing_fingerprints_and_wrong_expiries() {
    let refusals = fleet_answer_refusals().await;
    assert_eq!(refusals["cases"].as_array().unwrap().len(), 6);
}

#[tokio::test]
async fn signed_answer_refusals_leave_the_card_pending() {
    for case in [
        "wrong-digest",
        "statement-mismatch",
        "oversize-envelope",
        "oversize-signature",
        "malformed-signature",
        "signature-without-envelope",
    ] {
        let f = fixture().await;
        let sender = requester();
        let original = body("approval");
        let mut filing = original.clone();
        if case == "statement-mismatch" {
            let mut statement = decoded(&filing["secret_use"]["items"][0]["statement_b64url"]);
            statement["secret"]["name"] = json!("another-key");
            filing["secret_use"]["items"][0]["statement_b64url"] = encoded(&statement);
        }
        let id = f.request(&sender, filing).await;
        let mut params = answer(&id, &original, true);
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
        let before = f.rows();
        assert_eq!(
            f.call(&operator(), "consent.answer", params.clone())
                .await
                .unwrap_err()["code"],
            "elicitation_invalid_answer",
            "{case}: {params}"
        );
        assert_eq!(f.rows(), before, "{case}");
        assert_eq!(
            f.stored_record(&id).state,
            cingulate_store::State::Pending,
            "{case}"
        );
    }
}

#[tokio::test]
async fn signed_answers_require_the_new_reader_feature() {
    let f = fixture().await;
    let sender = requester();
    let filing = body("approval");
    let id = f.request(&sender, filing.clone()).await;
    let mut params = answer(&id, &filing, true);
    params["clientFeatures"] = json!(["secret-use-approval"]);
    assert_eq!(
        f.call(&operator(), "consent.answer", params)
            .await
            .unwrap_err()["code"],
        "elicitation_secret_use_envelope_required"
    );
    assert_eq!(f.stored_record(&id).state, cingulate_store::State::Pending);
}

fn fleet_refusals(statement: &Value) -> Vec<Value> {
    let mut missing_mode = statement.clone();
    missing_mode.as_object_mut().unwrap().remove("mode");
    let mut asking = statement.clone();
    asking["asking_member_id"] = json!(member(&"44".repeat(16)));
    let mut bad_member = statement.clone();
    bad_member["member_id"] = json!("not-a-computer");
    vec![missing_mode, asking, bad_member]
}

#[tokio::test]
async fn non_vault_fleet_filing_from_aft_is_refused_at_the_first_fleet_item() {
    let f = fixture().await;
    let mut statement = fleet_statement();
    statement["v"] = json!("ck-secret-use-statement/v3");
    statement.as_object_mut().unwrap().remove("mode");
    let mut filing = statement_filing(&statement);
    let mut fleet = fleet_statement();
    fleet["request_id"] = json!("01HF7YAT000000000000000002");
    filing["secret_use"]["items"]
        .as_array_mut()
        .unwrap()
        .push(statement_filing(&fleet)["secret_use"]["items"][0].clone());

    let error = f
        .call(&requester(), "consent.request", filing)
        .await
        .unwrap_err();
    assert_eq!(error["code"], "elicitation_requester_refused");
    assert_eq!(
        error["message"],
        "secret_use.items[1].statement_b64url: only reserved:claustrum may file fleet statements"
    );
    assert!(f.rows()[0].is_empty());
}

#[tokio::test]
async fn non_vault_fleet_local_v2_filing_from_aft_is_refused() {
    let f = fixture().await;
    let error = f
        .call(&requester(), "consent.request", local_fleet_body())
        .await
        .unwrap_err();
    assert_eq!(error["code"], "elicitation_requester_refused");
    assert_eq!(
        error["message"],
        "secret_use.items[0].statement_b64url: only reserved:claustrum may file fleet statements"
    );
    assert!(f.rows()[0].is_empty());
}

#[tokio::test]
async fn non_vault_fleet_filing_from_cerebellum_is_refused() {
    let f = fixture().await;
    let stamp = filer("cerebellum", Some("agent-A"));
    let error = f
        .call(&stamp, "consent.request", fleet_body())
        .await
        .unwrap_err();
    assert_eq!(error["code"], "elicitation_requester_refused");
    assert_eq!(
        error["message"],
        "secret_use.items[0].statement_b64url: only reserved:claustrum may file fleet statements"
    );
    assert!(f.rows()[0].is_empty());
}

#[tokio::test]
async fn aft_can_still_file_a_forwarded_statement() {
    let f = fixture().await;
    let mut statement = decoded(&body("approval")["secret_use"]["items"][0]["statement_b64url"]);
    statement["v"] = json!("ck-secret-use-statement/v2");
    statement["asking_member_id"] = json!(member(&"44".repeat(16)));
    let id = f.request(&requester(), statement_filing(&statement)).await;
    let card = f.stored_record(&id);
    assert_eq!(card.requester, "reserved:aft");
    assert_eq!(card.state, cingulate_store::State::Pending);
}

#[tokio::test]
async fn fleet_statement_versions_check_mode_asking_and_member() {
    for statement in [fleet_statement(), local_fleet_statement()] {
        let f = named_fixture().await;
        let filing = json!({"kind":"secret_use","secret_use":{"items":[{
            "request_id":statement["request_id"],"statement_b64url":encoded(&statement)
        }]}});
        let id = f.request(&vault(), filing).await;
        let card = f
            .ok(
                &operator(),
                "consent.get",
                json!({"elicitationId":id,"clientFeatures":["secret-use-approval",FEATURE]}),
            )
            .await;
        assert_eq!(
            card["secretUse"]["computer"],
            json!({
                "member_id":member(&computer_fingerprint()),"machine_id":machine_id(),
                "short_id":"11111111","name":"Study computer","name_source":"paired","clash":false
            })
        );
        for refused in fleet_refusals(&statement) {
            let f = fixture().await;
            let filing = json!({"kind":"secret_use","secret_use":{"items":[{
                "request_id":refused["request_id"],"statement_b64url":encoded(&refused)
            }]}});
            assert_eq!(
                f.call(&requester(), "consent.request", filing)
                    .await
                    .unwrap_err()["code"],
                "elicitation_invalid_request"
            );
            assert!(f.rows()[0].is_empty());
        }
    }
}

#[tokio::test]
async fn vault_dedup_key_replaces_a_changed_pending_card() {
    let f = vault_fixture().await;
    let statement = vault_worker_statement();
    let first = f.request(&vault(), vault_filing(&statement)).await;
    // The vault reissues the request under the same key with a new request id.
    let mut changed = statement.clone();
    changed["request_id"] = json!("01HF7YAT000000000000000002");
    let mut filing = vault_filing(&changed);
    filing["dedup_key"] = statement["request_id"].clone();
    let second = f.request(&vault(), filing).await;
    assert_ne!(first, second);
    assert_eq!(
        f.stored_record(&first).state,
        cingulate_store::State::Withdrawn
    );
    assert_eq!(
        f.stored_record(&second).state,
        cingulate_store::State::Pending
    );
}

#[test]
fn v4_accepts_either_use_family_and_older_versions_keep_theirs() {
    let extended = fleet_statement();
    let [(_, flat, _), (_, prefixed, _), (_, login, _)] = flat_fleet_statements();
    for statement in [&extended, &flat, &prefixed, &login] {
        ConsentRequest::decode(statement_filing(statement))
            .unwrap_or_else(|error| panic!("{statement}: {error:?}"));
    }
    for (version, statement, accepted) in [
        ("ck-secret-use-statement/v3", &extended, true),
        ("ck-secret-use-statement/v3", &flat, false),
        ("ck-secret-use-statement/v3", &login, false),
        ("ck-secret-use-statement/v1", &flat, true),
        ("ck-secret-use-statement/v1", &login, true),
        ("ck-secret-use-statement/v1", &extended, false),
    ] {
        let mut older = statement.clone();
        older["v"] = json!(version);
        older.as_object_mut().unwrap().remove("mode");
        assert_eq!(
            ConsentRequest::decode(statement_filing(&older)).is_ok(),
            accepted,
            "{version}: {older}"
        );
    }
}

#[test]
fn fleet_local_program_filing_offers_once_only() {
    for mut statement in [local_fleet_statement(), local_ssh_fleet_statement()] {
        ConsentRequest::decode(statement_filing(&statement)).unwrap();
        for durations in [json!(["once", "session"]), json!(["session"]), json!([])] {
            statement["durations"] = durations;
            let error = ConsentRequest::decode(statement_filing(&statement)).unwrap_err();
            assert_eq!(error.code, "elicitation_invalid_request");
            assert_eq!(error.reason, Some("statement_invalid"));
        }
    }
    let mut v4 = fleet_statement();
    for durations in [json!(["once", "session"]), json!(["session"])] {
        v4["durations"] = durations;
        ConsentRequest::decode(statement_filing(&v4)).unwrap();
    }
}

#[test]
fn fleet_statements_refuse_grant_durations_at_filing() {
    for (mut statement, duration) in [
        (fleet_statement(), "permanent"),
        (local_ssh_fleet_statement(), "hour"),
    ] {
        statement["durations"] = json!([duration]);
        let error = ConsentRequest::decode(statement_filing(&statement)).unwrap_err();
        assert_eq!(error.code, "elicitation_invalid_request");
        assert_eq!(error.reason, Some("statement_invalid"));
    }

    let mut legacy = local_ssh_fleet_statement();
    legacy["v"] = json!("ck-secret-local-use-statement/v1");
    legacy.as_object_mut().unwrap().remove("mode");
    legacy["durations"] = json!(["once", "hour", "session"]);
    ConsentRequest::decode(statement_filing(&legacy)).unwrap();
}

#[tokio::test]
async fn fleet_member_matches_paired_fingerprint_not_machine_id() {
    for (fingerprint, expected) in [
        (
            unmatched_fingerprint(),
            json!({
                "member_id":member(&unmatched_fingerprint()),"short_id":"33333333",
                "name":"Unknown computer ‹33333333›","name_source":"unknown","clash":false
            }),
        ),
        (
            paired_fingerprint(),
            json!({
                "member_id":member(&paired_fingerprint()),"machine_id":unmatched_fingerprint(),
                "short_id":"44444444","name":"Guest computer","name_source":"paired","clash":false
            }),
        ),
    ] {
        let f = named_fixture().await;
        let mut statement = local_fleet_statement();
        statement["member_id"] = json!(member(&fingerprint));
        let id = f.request(&vault(), vault_filing(&statement)).await;
        let card = f
            .ok(
                &operator(),
                "consent.get",
                json!({"elicitationId":id,"clientFeatures":["secret-use-approval",FEATURE]}),
            )
            .await;
        assert_eq!(card["secretUse"]["computer"], expected);
    }
}

/// After the way back to an older version, a card may hold a statement that only the
/// newer one reads. It must not take the other cards out of the list.
#[tokio::test]
async fn one_unreadable_statement_leaves_the_other_cards_in_the_list() {
    let f = vault_fixture().await;
    let [(_, first, _), (_, mut second, _), _] = flat_fleet_statements();
    second["request_id"] = json!("01HF7YAT000000000000000002");
    let newer = f.request(&vault(), vault_filing(&first)).await;
    let other = f.request(&vault(), vault_filing(&second)).await;
    let mut unknown = first.clone();
    unknown["added_later"] = json!(true);
    let changed = f
        .sql()
        .execute(
            "UPDATE elicitation_records SET record_json=replace(record_json, ?1, ?2) \
             WHERE elicitation_id=?3",
            [
                encoded(&first).as_str().unwrap(),
                encoded(&unknown).as_str().unwrap(),
                &newer,
            ],
        )
        .unwrap();
    assert_eq!(changed, 1);
    let list = f
        .call(
            &operator(),
            "consent.list_pending",
            json!({"clientFeatures": ["secret-use-approval", FEATURE]}),
        )
        .await
        .unwrap();
    let card = (list["records"].as_array().unwrap().iter())
        .find(|card| card["elicitationId"] == other)
        .unwrap_or_else(|| panic!("{list}"));
    assert_eq!(card["secretUse"]["computer"]["name"], "Study computer");
}

#[tokio::test]
async fn older_reader_cannot_see_or_answer_fleet_cards_even_after_pruning() {
    use watch_pending::{Watch, INSTANCE};
    let f = named_fixture().await;
    f.pin_store_instance(INSTANCE);
    let filing = vault_filing(&fleet_statement());
    let mut visible = Watch::open(
        &f.handler,
        &operator(),
        json!({"clientFeatures":["secret-use-approval",FEATURE]}),
    );
    let mut older = Watch::open(
        &f.handler,
        &operator(),
        json!({"clientFeatures":["secret-use-approval"]}),
    );
    visible.next_value().await;
    older.next_value().await;
    let id = f.request(&vault(), filing.clone()).await;
    assert_eq!(visible.next_value().await["card"]["elicitationId"], id);
    older.quiet().await;
    assert_eq!(
        f.ok(
            &operator(),
            "consent.list_pending",
            json!({"clientFeatures":["secret-use-approval"]})
        )
        .await["records"],
        json!([])
    );
    for (method, mut params) in [
        (
            "consent.get",
            json!({"elicitationId":id,"clientFeatures":["secret-use-approval"]}),
        ),
        ("consent.answer", answer(&id, &filing, true)),
    ] {
        if method == "consent.answer" {
            params["clientFeatures"] = json!(["secret-use-approval"]);
        }
        let error = f.call(&operator(), method, params).await.unwrap_err();
        assert_eq!(
            error["code"],
            if method == "consent.get" {
                "elicitation_not_found"
            } else {
                "elicitation_secret_use_envelope_required"
            }
        );
    }
    f.ok(&operator(), "consent.answer", answer(&id, &filing, true))
        .await;
    assert_eq!(visible.next_value().await["card"]["state"], "answered");
    older.quiet().await;
    f.clock
        .set(secret_use::NOW + cingulate_store::RETENTION_MS + 1);
    f.handler.timer_tick().await.unwrap();
    assert_eq!(visible.next_value().await["type"], "removed");
    older.quiet().await;
    for watch in [visible, older] {
        watch.unsubscribe();
        watch.outcome().await;
    }
}

fn assert_corpus(corpus: &str, files: BTreeMap<String, Vec<u8>>) {
    let root = support::corpus(corpus);
    for (name, bytes) in &files {
        assert_eq!(
            &fs::read(root.join(name)).unwrap(),
            bytes,
            "{corpus}/{name}"
        );
    }
    let actual: BTreeSet<_> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    let expected: BTreeSet<_> = files
        .keys()
        .cloned()
        .chain(["README.md".into(), "SHA256SUMS".into()])
        .collect();
    assert_eq!(actual, expected, "{corpus} file coverage");
    let mut checksummed = files;
    checksummed.insert(
        "README.md".into(),
        fs::read(root.join("README.md")).unwrap(),
    );
    let sums: String = checksummed
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    assert_eq!(fs::read_to_string(root.join("SHA256SUMS")).unwrap(), sums);
}

#[tokio::test]
async fn signed_answer_corpus_matches_the_real_handlers() {
    assert_corpus(ENVELOPE_CORPUS, generate_envelope().await);
}

#[tokio::test]
async fn fleet_statement_corpus_matches_the_real_handlers() {
    assert_corpus(FLEET_CORPUS, generate_fleet().await);
}

#[tokio::test]
async fn paired_desktop_uses_the_same_signed_answer_route() {
    let f = fixture().await;
    let sender = requester();
    let filing = body("approval");
    let id = f.request(&sender, filing.clone()).await;
    let reply = f
        .ok(
            &paired_desktop(secret_use::DEVICE),
            "consent.answer",
            answer(&id, &filing, true),
        )
        .await;
    assert_eq!(reply["ok"], true);
    assert_eq!(
        reply["elicitation"]["secretUseAnswer"]["signature_b64url"],
        json!(signature())
    );
    assert_eq!(
        f.stored_record(&id).answered_device.as_deref(),
        Some(secret_use::DEVICE)
    );
}
