use std::collections::BTreeMap;

use cingulate_grant::{Action, Decision, Effect, Holder};
use cortexkit_fleet_records::{
    fingerprint, signing_input, Context, DeviceKey, KeyBook, Kind, Signer,
};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use rsa::{
    pkcs8::EncodePublicKey,
    signature::{SignatureEncoding, Signer as _},
    RsaPrivateKey, RsaPublicKey,
};
use sha2::Sha256;
use subc_client_rs::HandlerOutcome;

use super::*;
use crate::watch_pending::Watch;

#[allow(dead_code)]
#[path = "grant_variants_batch_v2.rs"]
pub mod v2;

pub const CORPUS: &str = "grant-card-batch-v1";
const FEATURE: &str = "grant-card-batch";
const EARLIEST: u64 = NOW + 100_000;

fn inputs() -> [GrantInput; 5] {
    let head_only = inputs::agent_secret();
    let mut with_workers = head_only.clone();
    let Holder::Agent { workers, .. } = &mut with_workers.rows[0].holder else {
        unreachable!()
    };
    *workers = Some(true);
    with_workers.rows[0].subject.id = "artifact-token".into();

    let mut remote_flow = inputs::flow_site();
    let Holder::Flow { machine_id, .. } = &mut remote_flow.rows[0].holder else {
        unreachable!()
    };
    *machine_id = PAIRED.into();
    remote_flow.computers = vec![PAIRED.into()];

    let mut records = [
        head_only,
        with_workers,
        inputs::flow_api(),
        remote_flow,
        inputs::grouped(),
    ];
    for (index, input) in records.iter_mut().enumerate() {
        // Deliberately use nonascending grant IDs, to catch order from a SQL scan.
        input.grant_id = format!("{:02x}", 0x40 - index).repeat(16);
        input.decision = Decision::KeepExisting;
    }
    records
}

fn filing() -> Value {
    let records = inputs()
        .into_iter()
        .enumerate()
        .map(|(index, input)| entry(input, if index == 2 { EARLIEST } else { DELIVERY }))
        .collect::<Vec<_>>();
    json!({"kind":"grant","grant":{"records":records}})
}

async fn approve() -> Value {
    let f = fixture().await;
    let operator = grant_card::phone();
    let filing = filing();
    let records = filing["grant"]["records"].as_array().unwrap();
    let older = json!({"clientFeatures":["grant-card","grant-card-groups","grant-card-secrets"]});
    let current = json!({"clientFeatures":features(FEATURE)});
    let mut watch = Watch::open(&f.handler, &operator, current.clone());
    let mut old_watch = Watch::open(&f.handler, &operator, older.clone());
    let initial = watch.next_value().await;
    let old_initial = old_watch.next_value().await;
    assert_eq!(initial, old_initial);
    assert_eq!(initial, json!({"type":"reread"}));
    let file = capture(&f, &guards(), "consent.request", filing.clone()).await;
    let id = id(&file);
    let list = capture(&f, &operator, "consent.list_pending", current.clone()).await;
    let get = capture(
        &f,
        &operator,
        "consent.get",
        json!({"elicitationId":id,"clientFeatures":features(FEATURE)}),
    )
    .await;
    let card = &get["reply"]["result"];
    assert_eq!(list["reply"]["result"]["records"], json!([card]));
    assert_eq!(card["expiresAtMs"], EARLIEST);
    assert_eq!(card["default"], "decline");
    assert_eq!(card["onExpiry"], "deny");
    assert_eq!(card["title"], "Keep these permissions?");
    assert_eq!(
        card["options"],
        json!([
            {"id":"approve","label":"Approve","effect":"grant"},
            {"id":"decline","label":"Decline","effect":"decline"},
        ])
    );
    let served = card["grant"]["records"].as_array().unwrap();
    assert_eq!(served.len(), 5);
    for (item, filed) in served.iter().zip(records) {
        assert_eq!(item["record_b64url"], filed["record_b64url"]);
        assert_eq!(item["card"]["title"], "Keep these permissions?");
    }
    assert_eq!(served[0]["card"]["rows"][0]["holder"]["workers"], false);
    assert_eq!(served[1]["card"]["rows"][0]["holder"]["workers"], true);
    assert_eq!(served[2]["card"]["computers"][0]["machine_id"], LOCAL);
    assert_eq!(served[3]["card"]["computers"][0]["machine_id"], PAIRED);
    assert_eq!(served[4]["card"]["rows"][0]["methods"], json!(["GET"]));
    assert_eq!(
        served[2]["card"]["rows"][0]["holder"]["flow"]["flow_id"],
        "daily-fetch"
    );
    assert!(served[0]["card"]["rows"][0]["holder"].get("flow").is_none());
    // This set is older than `signatureList`, so its cards are kept without it.
    let added = crate::support::historical_reply(watch.next_value().await);
    assert_eq!(added["card"], *card);

    let old_list = capture(&f, &operator, "consent.list_pending", older.clone()).await;
    assert_eq!(old_list["reply"]["result"]["records"], json!([]));
    let mut old_answer = older.clone();
    old_answer["elicitationId"] = json!(id);
    let old_get = capture(&f, &operator, "consent.get", old_answer.clone()).await;
    refused(&old_get, "elicitation_not_found", "not found");
    old_answer["choiceId"] = json!("decline");
    let old_answer = capture(&f, &operator, "consent.answer", old_answer).await;
    refused(&old_answer, "elicitation_grant_card_required", "");
    let mut old_required_features = vec![];
    for missing in ["grant-card-secrets", "grant-card-groups", "grant-card"] {
        let mut features = features(FEATURE);
        features
            .as_array_mut()
            .unwrap()
            .retain(|feature| feature != missing);
        let exchange = capture(
            &f,
            &operator,
            "consent.get",
            json!({"elicitationId":id,"clientFeatures":features}),
        )
        .await;
        refused(&exchange, "elicitation_not_found", "not found");
        old_required_features.push(exchange);
    }

    let (signatures, public_keys): (Vec<_>, Vec<_>) = records
        .iter()
        .map(|entry| p256_signature(entry, [7; 32]))
        .unzip();
    assert!(public_keys.iter().all(|key| key == &public_keys[0]));
    let signer =
        json!({"signer":signatures[0]["signer"], "signer_public_key_sec1_b64url":public_keys[0]});
    let answer = |signatures: &[Value]| json!({"elicitationId":id,"clientFeatures":features(FEATURE),"choiceId":"approve","grantSignatures":signatures});
    let missing = capture(&f, &operator, "consent.answer", answer(&signatures[..4])).await;
    refused(
        &missing,
        "elicitation_invalid_answer",
        "exactly one signature",
    );
    let mut extra = signatures.clone();
    extra.push(signatures[0].clone());
    let extra = capture(&f, &operator, "consent.answer", answer(&extra)).await;
    refused(&extra, "elicitation_invalid_answer", "");
    let mut malformed = signatures.clone();
    malformed[0]["signature_b64url"] = json!("!");
    let malformed = capture(&f, &operator, "consent.answer", answer(&malformed)).await;
    refused(
        &malformed,
        "elicitation_invalid_answer",
        "grantSignatures[0].signature_b64url",
    );
    assert_eq!(f.stored_record(id).state, cingulate_store::State::Pending);
    assert!(outbox(&f).is_empty());

    let mut reversed = signatures.clone();
    reversed.reverse();
    // Fail an outbox insert after earlier rows were inserted in the transaction.
    // Neither those rows nor the answer may survive a database error.
    f.sql()
        .execute_batch(&format!(
            "CREATE TRIGGER fail_one_insert BEFORE INSERT ON grant_card_outbox
        WHEN NEW.grant_id = '{}' BEGIN SELECT RAISE(ABORT, 'test insert failure'); END;",
            signatures[3]["grant_id"].as_str().unwrap()
        ))
        .unwrap();
    assert!(f
        .call(&operator, "consent.answer", answer(&reversed))
        .await
        .is_err());
    assert_eq!(f.stored_record(id).state, cingulate_store::State::Pending);
    assert!(outbox(&f).is_empty());
    f.sql()
        .execute_batch("DROP TRIGGER fail_one_insert")
        .unwrap();
    let approve = capture(&f, &operator, "consent.answer", answer(&reversed)).await;
    assert_eq!(approve["reply"]["result"]["ok"], true, "{approve}");
    assert!(approve["reply"]["result"]["elicitation"]
        .get("grant_containers")
        .is_none());
    let replay = capture(&f, &operator, "consent.answer", answer(&signatures)).await;
    assert_eq!(replay["reply"]["result"]["alreadyAnswered"], true);
    let read = requester_get(&f, id).await;
    let result = &read["reply"]["result"];
    let await_read = capture(
        &f,
        &guards(),
        "consent.await",
        json!({"elicitation_id":id,"timeout_ms":0}),
    )
    .await;
    let answers = capture(&f, &guards(), "consent.answers", json!({"since":0})).await;
    assert_eq!(await_read["reply"]["result"], *result);
    assert_eq!(answers["reply"]["result"]["records"], json!([result]));
    assert_eq!(result["answered_choice_id"], "approve");
    assert!(result.get("grant_container_b64url").is_none());
    let receipts = result["grant_containers"].as_array().unwrap();
    assert_eq!(receipts.len(), 5);
    for ((receipt, record), signature) in receipts.iter().zip(records).zip(&signatures) {
        assert_eq!(receipt.as_object().unwrap().len(), 2);
        assert_eq!(receipt["grant_id"], signature["grant_id"]);
        assert_container(&receipt["container_b64url"], record, signature);
    }
    let ids = outbox(&f);
    assert_eq!(
        ids,
        inputs()
            .into_iter()
            .rev()
            .map(|input| input.grant_id)
            .collect::<Vec<_>>()
    );
    let later_input = GrantInput {
        decision: Decision::KeepExisting,
        ..inputs::agent_secret()
    };
    let later = capture(
        &f,
        &guards(),
        "consent.request",
        json!({
            "kind":"grant","grant":entry(later_input, DELIVERY),
        }),
    )
    .await;
    let old_changed = old_watch.next_value().await;
    assert_eq!(old_changed["card"]["elicitationId"], super::id(&later));
    for stream in [watch, old_watch] {
        stream.unsubscribe();
        assert!(matches!(stream.outcome().await, HandlerOutcome::Streamed));
    }
    json!({"signers":[signer],"file":file,"list":list,"get":get,"watch":{"params":current,"items":[initial,added]},
        "old_reader":{"list":old_list,"get":old_get,"answer":old_answer,"missing_existing_feature":old_required_features,
            "watch":{"params":older,"items":[old_initial,old_changed],"later_single_filing":later}},
        "missing_signature":missing,"extra_signature":extra,"malformed_signature":malformed,
        "approve":approve,"repeat":replay,"requester_get":read,"requester_await":await_read,"requester_answers":answers,"outbox":ids})
}

async fn approve_with_rsa() -> Value {
    let f = fixture().await;
    let operator = grant_card::paired_desktop();
    let filing = filing();
    let records = filing["grant"]["records"].as_array().unwrap();
    let file = capture(&f, &guards(), "consent.request", filing.clone()).await;
    let id = id(&file);
    // A fixed generator seed makes the synthetic approval key reproducible.
    let private = RsaPrivateKey::new(&mut ChaCha20Rng::from_seed([42; 32]), 2048).unwrap();
    let public = RsaPublicKey::from(&private);
    let spki = public.to_public_key_der().unwrap();
    let fp = fingerprint(spki.as_bytes());
    let signer = Signer::Device {
        fingerprint: fp.clone(),
    };
    let key = rsa::pkcs1v15::SigningKey::<Sha256>::new(private);
    let signatures = records
        .iter()
        .map(|entry| {
            let record = record(entry);
            let bytes = signing_input(&record, &signer);
            let raw = key.sign(&bytes).to_vec();
            assert_eq!(raw.len(), 256);
            let Record::Grant(record) = record else {
                unreachable!()
            };
            json!({"grant_id":record.id,"signer":fp,"signature_b64url":URL_SAFE_NO_PAD.encode(raw)})
        })
        .collect::<Vec<_>>();
    let approve = capture(&f, &operator, "consent.answer", json!({
        "elicitationId":id,"clientFeatures":features(FEATURE),"choiceId":"approve","grantSignatures":signatures,
    })).await;
    assert_eq!(approve["reply"]["result"]["ok"], true, "{approve}");
    let read = requester_get(&f, id).await;
    let containers = read["reply"]["result"]["grant_containers"]
        .as_array()
        .unwrap();
    assert_eq!(containers.len(), records.len());
    for ((container, entry), signature) in containers.iter().zip(records).zip(&signatures) {
        assert_eq!(container["grant_id"], signature["grant_id"]);
        assert_container(&container["container_b64url"], entry, signature);
        verify_device_container(&container["container_b64url"], entry, &fp, spki.as_bytes());
    }
    assert_eq!(outbox(&f).len(), records.len());
    json!({"signers":[{"signer":fp,"signer_public_key_spki_b64url":URL_SAFE_NO_PAD.encode(spki.as_bytes())}],
        "file":file,"approve":approve,"requester_get":read})
}

fn verify_device_container(container: &Value, entry: &Value, signer: &str, public_key: &[u8]) {
    struct RegisteredKey<'a> {
        signer: &'a str,
        public_key: &'a [u8],
    }
    impl KeyBook for RegisteredKey<'_> {
        fn device(&self, fingerprint: &str) -> Option<DeviceKey> {
            (fingerprint == self.signer).then(|| DeviceKey {
                public_key: self.public_key.to_vec(),
                registered_at_ms: ISSUED - 1,
                removed_after: None,
            })
        }

        fn computer(&self, _: &str) -> Vec<[u8; 32]> {
            vec![]
        }
    }
    let Record::Grant(grant) = record(entry) else {
        unreachable!()
    };
    let Computers::Listed(computers) = &grant.computers else {
        unreachable!()
    };
    let keys = RegisteredKey { signer, public_key };
    let context = Context {
        expected_kinds: &[Kind::Grant],
        fleet_id: &grant.fleet_id,
        machine_id: &computers[0],
        now_ms: NOW,
        keys: &keys,
        first_apply: true,
    };
    let bytes = URL_SAFE_NO_PAD.decode(container.as_str().unwrap()).unwrap();
    cortexkit_fleet_records::verify(&bytes, &context).unwrap();
}

async fn decline() -> Value {
    let f = fixture().await;
    let operator = grant_card::phone();
    let file = capture(&f, &guards(), "consent.request", filing()).await;
    let id = id(&file);
    let params =
        json!({"elicitationId":id,"clientFeatures":features(FEATURE),"choiceId":"decline"});
    let mut extra = params.clone();
    extra["grantSignatures"] = json!([]);
    let refused_decline = capture(&f, &operator, "consent.answer", extra).await;
    refused(
        &refused_decline,
        "elicitation_invalid_answer",
        "not permitted",
    );
    let answer = capture(&f, &operator, "consent.answer", params).await;
    assert_eq!(answer["reply"]["result"]["ok"], true);
    let read = requester_get(&f, id).await;
    let result = &read["reply"]["result"];
    assert_eq!(result["answered_choice_id"], "decline");
    assert!(result.get("grant_containers").is_none());
    assert!(outbox(&f).is_empty());
    json!({"decline_with_signatures":refused_decline,"answer":answer,"requester_get":read})
}

fn large_entry(index: u8) -> Value {
    let mut input = inputs::input(index, vec![]);
    input.decision = Decision::KeepExisting;
    let mut row = inputs::token_row();
    row.actions = (0..32)
        .map(|action| Action {
            id: format!("action-{action:02}"),
            definition_digest: "01".repeat(32),
            label: "x".repeat(120),
            effect: Effect::Read,
        })
        .collect();
    input.rows = (0..7)
        .map(|i| {
            let mut row = row.clone();
            row.subject.id = format!("credential:tokenkey:example-{i}");
            row
        })
        .collect();
    entry(input, DELIVERY)
}

async fn invalid_filings() -> Vec<Value> {
    let f = fixture().await;
    let base = filing();
    let first = base["grant"]["records"][0].clone();
    let mutate = |path: &str, value: Value| {
        let mut filing = base.clone();
        *filing.pointer_mut(path).unwrap() = value;
        filing
    };
    let set = |key: &str, value: Value| {
        let mut filing = base.clone();
        filing["grant"][key] = value;
        filing
    };
    let with_records = |records: Vec<Value>| json!({"kind":"grant","grant":{"records":records}});
    let [one, two, three, _, _] = inputs();
    let changed_decision = GrantInput {
        decision: Decision::Install,
        ..two.clone()
    };
    let wrong_issuer = GrantInput {
        issuer: "plexus".into(),
        ..two.clone()
    };
    let mut extra = first.clone();
    extra["description"] = json!("never used");
    let mut ttl = base.clone();
    ttl["expires_in_ms"] = json!(EARLIEST - NOW + 1);
    let many_rows = |mut input: GrantInput| {
        let row = inputs::agent_secret().rows.remove(0);
        input.rows = (0..33)
            .map(|i| {
                let mut row = row.clone();
                row.subject.id = format!("key-{i}");
                row
            })
            .collect();
        entry(input, DELIVERY)
    };
    let many_computers = |mut input: GrantInput, start: u64| {
        input.computers = (start..start + 33).map(|i| format!("{i:032x}")).collect();
        entry(input, DELIVERY)
    };
    let many_bytes = (1..=5).map(large_entry).collect::<Vec<_>>();
    assert!(
        many_bytes
            .iter()
            .map(|record| URL_SAFE_NO_PAD
                .decode(record["payload_b64url"].as_str().unwrap())
                .unwrap()
                .len())
            .sum::<usize>()
            > 262_144
    );
    filing_refusals(
        &f,
        vec![
            (
                "too-few-records",
                with_records(vec![first.clone()]),
                "grant.records",
            ),
            (
                "too-many-records",
                with_records(vec![first.clone(); 33]),
                "grant.records",
            ),
            (
                "with-alternatives",
                set("alternatives", json!([first])),
                "grant.alternatives",
            ),
            (
                "with-local-choices",
                set("local_choices", json!(["once"])),
                "grant.local_choices",
            ),
            (
                "with-local-statement",
                set("local_statement_b64url", json!("AA")),
                "grant.local_statement_b64url",
            ),
            (
                "with-single-record",
                set("record_b64url", first["record_b64url"].clone()),
                "grant.record_b64url",
            ),
            (
                "unknown-entry-member",
                mutate("/grant/records/1", extra),
                "grant.records[1].description",
            ),
            (
                "malformed-record",
                mutate("/grant/records/1/record_b64url", json!("!")),
                "grant.records[1].record_b64url",
            ),
            (
                "malformed-payload",
                mutate("/grant/records/1/payload_b64url", json!("!")),
                "grant.records[1].payload_b64url",
            ),
            (
                "payload-digest-mismatch",
                mutate(
                    "/grant/records/1/payload_b64url",
                    first["payload_b64url"].clone(),
                ),
                "grant.records[1].payload_b64url",
            ),
            (
                "duplicate-id",
                mutate("/grant/records/1", first),
                "grant.records[1].payload_b64url.grant_id",
            ),
            (
                "different-decision",
                mutate("/grant/records/1", entry(changed_decision, DELIVERY)),
                "grant.records[1].payload_b64url.decision",
            ),
            (
                "wrong-filer",
                mutate("/grant/records/1", entry(wrong_issuer, DELIVERY)),
                "grant.records[1].payload_b64url.issuer",
            ),
            (
                "too-many-rows",
                with_records(vec![many_rows(one.clone()), many_rows(two.clone())]),
                "grant.records[1].payload_b64url.rows",
            ),
            (
                "too-many-computers",
                with_records(vec![many_computers(one, 100), many_computers(two, 200)]),
                "grant.records[1].payload_b64url.computers",
            ),
            (
                "too-many-bytes",
                with_records(many_bytes),
                "grant.records[4].payload_b64url",
            ),
            (
                "expired-record",
                mutate("/grant/records/2", entry(three, NOW)),
                "grant.records[2].record_b64url.deliver_until_ms",
            ),
            (
                "expiry-after-earliest",
                ttl,
                "grant.records[2].record_b64url.deliver_until_ms",
            ),
        ],
    )
    .await
}

pub async fn generate() -> BTreeMap<&'static str, Vec<u8>> {
    grant_card::vector_files(
        CORPUS,
        json!({"kind":CORPUS, "approved":approve().await, "approved_rsa_2048":approve_with_rsa().await,
        "declined":decline().await, "filing_refusals":invalid_filings().await}),
    )
}
