use std::collections::BTreeMap;

use cingulate_grant::{Decision, Holder};
use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature, SigningKey,
};
use sha2::{Digest, Sha256};
use subc_client_rs::HandlerOutcome;

use super::*;
use crate::watch_pending::Watch;

pub const CORPUS: &str = "grant-card-alternatives-v1";
pub const FEATURE: &str = "grant-card-alternatives";
const REQUEST: &str = "01HF7YAT000000000000000001";
const LOCAL_EXPIRY: u64 = NOW + 300_000;

fn alternatives() -> [GrantInput; 3] {
    let mut hour = inputs::agent_secret();
    hour.rows[0].subject.destination.as_mut().unwrap().r#use = destination_use("*.github.com");
    hour.expires_at_ms = Some(ISSUED as i64 + 3_600_000);
    let mut lasting = hour.clone();
    lasting.grant_id = "23".repeat(16);
    lasting.expires_at_ms = None;
    let mut workers = lasting.clone();
    workers.grant_id = "24".repeat(16);
    workers.rows[0].holder = Holder::Agent {
        agent_id: "agent-A".into(),
        workers: Some(true),
    };
    [hour, lasting, workers]
}

/// The same access for an hour and until revoked, on a card without a local
/// statement, so that it stays open until `delivery`.
#[allow(dead_code)]
pub fn hour_or_lasting(delivery: u64) -> [Value; 2] {
    let [hour, lasting, _] = alternatives();
    [entry(hour, delivery), entry(lasting, delivery)]
}

fn destination_use(host: &str) -> Value {
    json!({"rules":[{"host":host,"path_prefix":"/repos"}],"location":"authorization_bearer"})
}

fn statement() -> Value {
    statement_until(LOCAL_EXPIRY)
}

fn statement_until(request_expires_at_ms: u64) -> Value {
    json!({
        "v":"ck-secret-use-statement/v4", "mode":"fleet", "request_id":REQUEST,
        "member_id":format!("fed-computer:{LOCAL}"), "agent_id":"agent-A",
        "scope":{"owner":"reserved:prefrontal-core","kind":"head","ref":"H","epoch":1},
        "coverage":"scope", "secret":{"name":"github-token","kind":"agent_api_key","incarnation":"00".repeat(16)},
        "use":destination_use("*.github.com"),
        "durations":["once","session"], "request_expires_at_ms":request_expires_at_ms,
    })
}

fn encoded(value: &Value) -> String {
    URL_SAFE_NO_PAD.encode(serde_jcs::to_vec(value).unwrap())
}

pub fn filing() -> Value {
    let entries = alternatives().map(|input| entry(input, DELIVERY));
    // The full filing intentionally uses a different order than the options.
    json!({"kind":"grant","grant":{
        "alternatives":[entries[2],entries[0],entries[1]], "local_choices":["once","session"],
        "local_statement_b64url":encoded(&statement()),
    }})
}

/// The same card without an hour in any form.
fn filing_without_an_hour() -> Value {
    let mut filing = filing();
    filing["grant"]["alternatives"]
        .as_array_mut()
        .unwrap()
        .remove(1);
    filing
}

fn signed_local(params: &mut Value, choice: &str, scalar: [u8; 32]) {
    let digest = format!(
        "{:x}",
        Sha256::digest(serde_jcs::to_vec(&statement()).unwrap())
    );
    let key = SigningKey::from_bytes((&scalar).into()).unwrap();
    let public = key.verifying_key().to_encoded_point(false);
    let envelope = serde_jcs::to_vec(&json!({
        "v":"ck-secret-use-envelope/v1", "items":[{"request_id":REQUEST,"statement_sha256":digest}],
        "decision":"allow", "duration":choice, "grant_expires_at_ms": NOW + if choice == "once" { 600_000 } else { 86_400_000 },
        "device_fingerprint":cortexkit_fleet_records::fingerprint(public.as_bytes()), "issued_at_ms":NOW,
    })).unwrap();
    let signature: Signature = key.sign(&envelope);
    params["envelope_b64url"] = json!(URL_SAFE_NO_PAD.encode(&envelope));
    params["signature_b64url"] = json!(URL_SAFE_NO_PAD.encode(signature.to_der()));
    params["secretUseAnswer"] = json!({
        "decision":"allow","duration":choice,"items":[{"request_id":REQUEST,"decision":"allow"}],
        "envelope_sha256":format!("{:x}",Sha256::digest(&envelope)),
    });
}

/// The same records in another order. They can wait on one card only, so the
/// first card is withdrawn before.
async fn reordered_filing() -> (Value, Value) {
    let f = fixture().await;
    let first = f.request(&guards(), filing()).await;
    f.ok(
        &guards(),
        "consent.withdraw",
        json!({"elicitation_id":first}),
    )
    .await;
    let mut reordered = filing();
    reordered["grant"]["alternatives"]
        .as_array_mut()
        .unwrap()
        .rotate_left(1);
    let file = capture(&f, &guards(), "consent.request", reordered).await;
    let get = capture(
        &f,
        &grant_card::phone(),
        "consent.get",
        json!({"elicitationId":id(&file),"clientFeatures":features(FEATURE)}),
    )
    .await;
    (file, get)
}

async fn served_and_gating() -> Value {
    let f = fixture().await;
    let requester = guards();
    let phone = grant_card::phone();
    let old_params =
        json!({"clientFeatures":["grant-card","grant-card-groups","grant-card-secrets"]});
    let params = json!({"clientFeatures":features(FEATURE)});
    let mut watch = Watch::open(&f.handler, &phone, params.clone());
    let mut old = Watch::open(&f.handler, &phone, old_params.clone());
    let first_item = watch.next_value().await;
    let old_first_item = old.next_value().await;
    assert_eq!(first_item, json!({"type":"reread"}));
    assert_eq!(old_first_item, first_item);

    let file = capture(&f, &requester, "consent.request", filing()).await;
    let first = id(&file);
    let get = capture(
        &f,
        &phone,
        "consent.get",
        json!({"elicitationId":first,"clientFeatures":features(FEATURE)}),
    )
    .await;
    let first_card = &get["reply"]["result"];
    let first_changed = watch.next_value().await;
    assert_eq!(first_changed["card"], *first_card);
    assert_eq!(first_card["default"], "decline");
    assert_eq!(first_card["onExpiry"], "deny");
    assert_eq!(first_card["expiresAtMs"], LOCAL_EXPIRY);
    assert!(first_card["grant"].get("card").is_none());
    let options = first_card["options"].as_array().unwrap();
    let ids = alternatives().map(|input| input.grant_id);
    assert_eq!(
        *options,
        vec![
            json!({"id":"once","label":"Once","detail":"Covers only this Fonso, not its workers.","effect":"grant"}),
            json!({"id":"session","label":"For a day","detail":"Covers only this Fonso, not its workers.","effect":"grant"}),
            json!({"id":format!("grant:{}",ids[0]),"label":"For an hour","detail":"Covers only this Fonso, not its workers.","effect":"grant","grant_id":ids[0],"duration":"hour","workers":false}),
            json!({"id":format!("grant:{}",ids[1]),"label":"Until you revoke it","detail":"Covers only this Fonso, not its workers.","effect":"grant","grant_id":ids[1],"duration":"lasting","workers":false}),
            json!({"id":format!("grant:{}",ids[2]),"label":"Until you revoke it","detail":"Covers the Fonso and all its workers.","effect":"grant","grant_id":ids[2],"duration":"lasting","workers":true}),
            json!({"id":"decline","label":"Decline","effect":"decline"}),
        ]
    );
    assert_eq!(
        first_card["grant"]["alternatives"][0]["card"]["rows"][0]["holder"]["workers"],
        true
    );

    let (refile, reget) = reordered_filing().await;
    assert_eq!(first_card["options"], reget["reply"]["result"]["options"]);
    // A second card of the same kind, so that the watch passes one that isn't
    // recorded.
    let mut other = filing();
    other["grant"]["alternatives"] = json!(["26", "27", "28"]
        .into_iter()
        .zip(alternatives())
        .map(|(byte, mut input)| {
            input.grant_id = byte.repeat(16);
            entry(input, DELIVERY)
        })
        .collect::<Vec<_>>());
    let other = capture(&f, &requester, "consent.request", other).await;
    let mut old_get = old_params.clone();
    old_get["elicitationId"] = json!(first);
    let old_list = capture(&f, &phone, "consent.list_pending", old_params.clone()).await;
    assert_eq!(old_list["reply"]["result"]["records"], json!([]));
    let missing = capture(&f, &phone, "consent.get", old_get.clone()).await;
    refused(&missing, "elicitation_not_found", "not found");
    old_get["choiceId"] = json!("decline");
    let old_answer = capture(&f, &phone, "consent.answer", old_get).await;
    refused(&old_answer, "elicitation_grant_card_required", "");

    assert_eq!(
        watch.next_value().await["card"]["elicitationId"],
        id(&other)
    );
    let withdraw = capture(
        &f,
        &requester,
        "consent.withdraw",
        json!({"elicitation_id":first}),
    )
    .await;
    let withdraw_get = capture(
        &f,
        &phone,
        "consent.get",
        json!({"elicitationId":first,"clientFeatures":features(FEATURE)}),
    )
    .await;
    let withdrawn = watch.next_value().await;
    assert_eq!(withdraw_get["reply"]["result"]["state"], "withdrawn");
    assert_eq!(withdrawn["card"], withdraw_get["reply"]["result"]);
    assert!(outbox(&f).is_empty());
    let later = capture(
        &f,
        &grant_card::filer("plexus"),
        "consent.request",
        grant_card::filing("plexus", DELIVERY),
    )
    .await;
    let old_changed = old.next_value().await;
    assert_eq!(old_changed["card"]["elicitationId"], id(&later));
    for stream in [watch, old] {
        stream.unsubscribe();
        assert!(matches!(stream.outcome().await, HandlerOutcome::Streamed));
    }
    json!({"file":file,"get":get,"refile":refile,"refile_get":reget,"withdraw_pending":withdraw,
        "withdrawn_get":withdraw_get,"watch":{"params":params,"items":[first_item,first_changed,withdrawn]},
        "old_reader":{"list":old_list,"get":missing,"answer":old_answer,
            "watch":{"params":old_params,"items":[old_first_item,old_changed],"later_single_filing":later}}})
}

/// Every choice of the card on each route. `served` also records the card.
async fn answers(filing: Value, served: bool) -> Vec<Value> {
    let entries = filing["grant"]["alternatives"].as_array().unwrap();
    let hour = entries.len() == 3;
    let mut cases = vec![];
    for (route, operator, scalar) in [
        ("paired-phone", grant_card::phone(), [7; 32]),
        ("paired-desktop", grant_card::paired_desktop(), [9; 32]),
        ("local-desktop", grant_card::desktop(), [8; 32]),
    ] {
        for choice in [
            "once",
            "session",
            "hour",
            "lasting",
            "lasting-workers",
            "decline",
        ] {
            if choice == "hour" && !hour {
                continue;
            }
            let f = fixture().await;
            let file = capture(&f, &guards(), "consent.request", filing.clone()).await;
            let id = id(&file);
            let index = match choice {
                "hour" => Some(1),
                "lasting" => Some(entries.len() - 1),
                "lasting-workers" => Some(0),
                _ => None,
            };
            let signed = index.map(|i| signature(&entries[i], scalar));
            let choice_id = signed.as_ref().map_or_else(
                || choice.to_owned(),
                |signature| format!("grant:{}", signature["grant_id"].as_str().unwrap()),
            );
            let mut answer =
                json!({"elicitationId":id,"clientFeatures":features(FEATURE),"choiceId":choice_id});
            if let Some(signature) = &signed {
                answer["grantSignatures"] = json!([signature]);
            }
            if route != "local-desktop" && matches!(choice, "once" | "session") {
                signed_local(&mut answer, choice, scalar);
            }
            let get = capture(
                &f,
                &operator,
                "consent.get",
                json!({"elicitationId":id,"clientFeatures":features(FEATURE)}),
            )
            .await;
            let options = get["reply"]["result"]["options"].to_string();
            assert_eq!(options.contains("For an hour"), hour, "{options}");
            let answered = capture(&f, &operator, "consent.answer", answer.clone()).await;
            assert_eq!(answered["reply"]["result"]["ok"], true, "{answered}");
            assert!(answered["reply"]["result"]["elicitation"]
                .get("grantLocalAnswer")
                .is_none());
            assert!(answered["reply"]["result"]["elicitation"]
                .get("secret_use_envelope_b64url")
                .is_none());
            let requester = requester_get(&f, id).await;
            let result = &requester["reply"]["result"];
            assert_eq!(result["answered_choice_id"], choice_id);
            let expected_outbox = match (index, signed) {
                (Some(i), Some(signature)) => {
                    assert_container(&result["grant_container_b64url"], &entries[i], &signature);
                    vec![signature["grant_id"].as_str().unwrap().to_owned()]
                }
                _ => {
                    assert!(result.get("grant_container_b64url").is_none());
                    vec![]
                }
            };
            assert_eq!(outbox(&f), expected_outbox);
            assert_eq!(
                result.get("secret_use_envelope_b64url"),
                answer.get("envelope_b64url")
            );
            assert_eq!(
                result.get("secret_use_signature_b64url"),
                answer.get("signature_b64url")
            );
            let mut case = json!({"route":route,"choice":choice,"answer":answered,"requester_get":requester,"outbox":expected_outbox});
            if served {
                case["file"] = file.clone();
                case["get"] = get;
            }
            cases.push(case);
        }
    }
    cases
}

async fn signature_refusals() -> Vec<Value> {
    let f = fixture().await;
    let operator = grant_card::phone();
    let filing = filing();
    let entries = filing["grant"]["alternatives"].as_array().unwrap();
    let file = capture(&f, &guards(), "consent.request", filing.clone()).await;
    let id = id(&file);
    let hour = signature(&entries[1], [7; 32]);
    let other = signature(&entries[0], [7; 32]);
    let mut malformed = hour.clone();
    malformed["signature_b64url"] = json!("AA");
    let mut malformed_signer = hour.clone();
    malformed_signer["signer"] = json!("wrong");
    let mut extra_member = hour.clone();
    extra_member["public_key"] = json!("not accepted");
    let hour_choice = format!("grant:{}", hour["grant_id"].as_str().unwrap());
    let mut cases = vec![];
    for (name, choice, signatures) in [
        ("missing", hour_choice.as_str(), None),
        ("duplicate", &hour_choice, Some(json!([hour, hour]))),
        ("extra", &hour_choice, Some(json!([hour, other]))),
        ("wrong-grant-id", &hour_choice, Some(json!([other]))),
        (
            "malformed-signature",
            &hour_choice,
            Some(json!([malformed])),
        ),
        (
            "malformed-signer",
            &hour_choice,
            Some(json!([malformed_signer])),
        ),
        (
            "extra-signature-member",
            &hour_choice,
            Some(json!([extra_member])),
        ),
        ("signature-on-decline", "decline", Some(json!([hour]))),
        (
            "record-signature-on-local-choice",
            "once",
            Some(json!([hour])),
        ),
    ] {
        let mut params =
            json!({"elicitationId":id,"clientFeatures":features(FEATURE),"choiceId":choice});
        if let Some(signatures) = signatures {
            params["grantSignatures"] = signatures;
        }
        let exchange = capture(&f, &operator, "consent.answer", params).await;
        refused(&exchange, "elicitation_invalid_answer", "");
        cases.push(json!({"case":name,"exchange":exchange}));
    }
    let bare = json!({"elicitationId":id,"clientFeatures":features(FEATURE),"choiceId":"once"});
    let mut valid = bare.clone();
    signed_local(&mut valid, "once", [7; 32]);
    let mut wrong_digest = valid.clone();
    wrong_digest["secretUseAnswer"]["envelope_sha256"] = json!("00".repeat(32));
    let mut wrong_duration = valid.clone();
    wrong_duration["choiceId"] = json!("session");
    let mut missing_der = valid.clone();
    missing_der
        .as_object_mut()
        .unwrap()
        .remove("signature_b64url");
    let mut malformed_der = valid.clone();
    malformed_der["signature_b64url"] = json!("AA");
    let mut oversize = valid.clone();
    oversize["envelope_b64url"] = json!(URL_SAFE_NO_PAD.encode(vec![0; 16_385]));
    let wrong_binding = |field: &str, value: Value| {
        let mut params = valid.clone();
        let mut envelope: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(params["envelope_b64url"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        *envelope.pointer_mut(field).unwrap() = value;
        let bytes = serde_jcs::to_vec(&envelope).unwrap();
        params["envelope_b64url"] = json!(URL_SAFE_NO_PAD.encode(&bytes));
        params["secretUseAnswer"]["envelope_sha256"] =
            json!(format!("{:x}", Sha256::digest(&bytes)));
        params
    };
    for (name, params) in [
        ("paired-local-unsigned", bare),
        ("local-wrong-digest", wrong_digest),
        ("local-wrong-duration", wrong_duration),
        ("local-missing-signature", missing_der),
        ("local-malformed-signature", malformed_der),
        ("local-oversize-envelope", oversize),
        (
            "local-wrong-statement",
            wrong_binding("/items/0/statement_sha256", json!("00".repeat(32))),
        ),
        (
            "local-pairing-fingerprint",
            wrong_binding("/device_fingerprint", json!(PAIRED)),
        ),
        (
            "local-wrong-expiry",
            wrong_binding("/grant_expires_at_ms", json!(NOW + 600_001)),
        ),
    ] {
        let exchange = capture(&f, &operator, "consent.answer", params).await;
        refused(&exchange, "elicitation_invalid_answer", "");
        cases.push(json!({"case":name,"exchange":exchange}));
    }
    assert_eq!(f.stored_record(id).state, cingulate_store::State::Pending);
    assert!(outbox(&f).is_empty());
    cases
}

async fn invalid_filings() -> Vec<Value> {
    let f = fixture().await;
    let base = filing();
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
    let first = base["grant"]["alternatives"][0].clone();
    let entry_one = |input| mutate("/grant/alternatives/1", entry(input, DELIVERY));
    let statement_with = |key: &str, value: Value| {
        let mut statement = statement();
        statement[key] = value;
        set("local_statement_b64url", json!(encoded(&statement)))
    };
    let [hour, lasting, workers] = alternatives();
    let mut wrong_head = hour.clone();
    wrong_head.rows[0].holder = Holder::Agent {
        agent_id: "agent-B".into(),
        workers: Some(false),
    };
    let mut wrong_secret = hour.clone();
    wrong_secret.rows[0].subject.id = "another-secret".into();
    let mut wrong_destination = hour.clone();
    wrong_destination.rows[0]
        .subject
        .destination
        .as_mut()
        .unwrap()
        .r#use = destination_use("*.example.com");
    let Record::Grant(mut different_fleet) = record(&base["grant"]["alternatives"][1]) else {
        unreachable!()
    };
    different_fleet.fleet_id = "45".repeat(16);
    let different_fleet =
        URL_SAFE_NO_PAD.encode(Record::Grant(different_fleet).canonical_bytes().unwrap());
    let mut missing_statement = base.clone();
    missing_statement["grant"]
        .as_object_mut()
        .unwrap()
        .remove("local_statement_b64url");
    let mut orphan_statement = base.clone();
    orphan_statement["grant"]
        .as_object_mut()
        .unwrap()
        .remove("local_choices");
    let mut unknown_entry = first.clone();
    unknown_entry["label"] = json!("Never use filer text");
    let mut mixed_heads = hour.clone();
    mixed_heads.rows.push(wrong_head.rows[0].clone());
    let mut mixed_coverage = workers.clone();
    let mut no_workers = wrong_secret.rows[0].clone();
    no_workers.holder = Holder::Agent {
        agent_id: "agent-A".into(),
        workers: Some(false),
    };
    mixed_coverage.rows.push(no_workers);
    let mut wide = hour.clone();
    let mut additional = wide.rows[0].clone();
    additional.subject.id = "unique".into();
    wide.rows.push(additional);
    let mut bad_ttl = base.clone();
    bad_ttl["expires_in_ms"] = json!(DELIVERY - NOW + 1);
    let mut late_for_local = base.clone();
    late_for_local["expires_in_ms"] = json!(LOCAL_EXPIRY - NOW + 1);
    let batch = set("records", json!([first, first]));
    let mut cases = filing_refusals(
        &f,
        vec![
            (
                "no-alternatives",
                set("alternatives", json!([])),
                "grant.alternatives",
            ),
            (
                "too-many-alternatives",
                set("alternatives", json!([first, first, first, first])),
                "grant.alternatives",
            ),
            ("with-batch", batch, "grant.alternatives"),
            (
                "with-single-record",
                set("record_b64url", first["record_b64url"].clone()),
                "grant.record_b64url",
            ),
            (
                "unknown-entry-member",
                mutate("/grant/alternatives/1", unknown_entry),
                "grant.alternatives[1].label",
            ),
            (
                "malformed-record",
                mutate("/grant/alternatives/1/record_b64url", json!("!!")),
                "grant.alternatives[1].record_b64url",
            ),
            (
                "malformed-payload",
                mutate("/grant/alternatives/1/payload_b64url", json!("!!")),
                "grant.alternatives[1].payload_b64url",
            ),
            (
                "payload-digest-mismatch",
                mutate(
                    "/grant/alternatives/1/payload_b64url",
                    first["payload_b64url"].clone(),
                ),
                "grant.alternatives[1].payload_b64url",
            ),
            (
                "duplicate-grant-id",
                mutate("/grant/alternatives/1", first),
                "grant.alternatives[1].payload_b64url.grant_id",
            ),
            (
                "duplicate-choice",
                entry_one(GrantInput {
                    grant_id: hour.grant_id.clone(),
                    ..workers.clone()
                }),
                "grant.alternatives[1].payload_b64url.expires_at_ms",
            ),
            (
                "not-one-hour",
                entry_one(GrantInput {
                    expires_at_ms: Some(NOW as i64 + 1),
                    ..hour.clone()
                }),
                "grant.alternatives[1].payload_b64url.expires_at_ms",
            ),
            (
                "different-payload-issuer",
                entry_one(GrantInput {
                    issuer: "plexus".into(),
                    ..hour.clone()
                }),
                "grant.alternatives[1].record_b64url.issuer",
            ),
            (
                "different-fleet",
                mutate(
                    "/grant/alternatives/1/record_b64url",
                    json!(different_fleet),
                ),
                "grant.alternatives[1].record_b64url.fleet_id",
            ),
            (
                "different-decision",
                entry_one(GrantInput {
                    decision: Decision::KeepExisting,
                    ..hour.clone()
                }),
                "grant.alternatives[1].payload_b64url.decision",
            ),
            (
                "different-computers",
                entry_one(GrantInput {
                    computers: vec![PAIRED.into()],
                    ..hour.clone()
                }),
                "grant.alternatives[1].payload_b64url.computers",
            ),
            (
                "different-replaces",
                entry_one(GrantInput {
                    replaces: vec!["30".repeat(16)],
                    ..hour.clone()
                }),
                "grant.alternatives[1].payload_b64url.replaces",
            ),
            (
                "different-head",
                entry_one(wrong_head),
                "grant.alternatives[1].payload_b64url.rows[0].holder.agent_id",
            ),
            (
                "different-secret",
                entry_one(wrong_secret),
                "grant.alternatives[1].payload_b64url.rows[0].subject",
            ),
            (
                "different-destination",
                entry_one(wrong_destination),
                "grant.alternatives[1].payload_b64url.rows[0].subject",
            ),
            (
                "different-row-count",
                entry_one(wide),
                "grant.alternatives[1].payload_b64url.rows",
            ),
            (
                "mixed-heads",
                mutate("/grant/alternatives", json!([entry(mixed_heads, DELIVERY)])),
                "grant.alternatives[0].payload_b64url.rows[1].holder.agent_id",
            ),
            (
                "mixed-workers",
                mutate(
                    "/grant/alternatives",
                    json!([entry(mixed_coverage, DELIVERY)]),
                ),
                "grant.alternatives[0].payload_b64url.rows[1].holder.workers",
            ),
            (
                "not-agent",
                mutate(
                    "/grant/alternatives",
                    json!([entry(inputs::flow_api(), DELIVERY)]),
                ),
                "grant.alternatives[0].payload_b64url.rows[0].holder",
            ),
            (
                "expired-record",
                mutate("/grant/alternatives/2", entry(lasting, NOW)),
                "grant.alternatives[2].record_b64url.deliver_until_ms",
            ),
            (
                "expiry-after-record",
                bad_ttl,
                "grant.alternatives[0].record_b64url.deliver_until_ms",
            ),
            (
                "expiry-after-local-statement",
                late_for_local,
                "grant.local_statement_b64url.request_expires_at_ms",
            ),
            (
                "missing-local-statement",
                missing_statement,
                "grant.local_statement_b64url",
            ),
            (
                "orphan-local-statement",
                orphan_statement,
                "grant.local_statement_b64url",
            ),
            (
                "empty-local-choices",
                set("local_choices", json!([])),
                "grant.local_choices",
            ),
            (
                "duplicate-local-choice",
                set("local_choices", json!(["once", "once"])),
                "grant.local_choices[1]",
            ),
            (
                "unknown-local-choice",
                set("local_choices", json!(["permanent"])),
                "grant.local_choices[0]",
            ),
            (
                "malformed-local-statement",
                set("local_statement_b64url", json!("!!")),
                "grant.local_statement_b64url",
            ),
            (
                "local-statement-missing-choice",
                statement_with("durations", json!(["once"])),
                "grant.local_statement_b64url.durations",
            ),
            (
                "local-statement-worker",
                statement_with(
                    "scope",
                    json!({"kind":"worker","owner":"reserved:prefrontal-core","ref":"W","epoch":1}),
                ),
                "grant.local_statement_b64url.scope",
            ),
            (
                "local-statement-different-head",
                statement_with("agent_id", json!("agent-B")),
                "grant.local_statement_b64url.agent_id",
            ),
            (
                "local-statement-different-secret",
                statement_with(
                    "secret",
                    json!({"name":"other","kind":"agent_api_key","incarnation":"00".repeat(16)}),
                ),
                "grant.local_statement_b64url.secret",
            ),
            (
                "local-statement-different-destination",
                statement_with("use", destination_use("*.example.com")),
                "grant.local_statement_b64url.use",
            ),
            (
                "local-statement-not-fleet-mode",
                statement_with("mode", json!("home")),
                "grant.local_statement_b64url",
            ),
            (
                "local-statement-bad-member-id",
                statement_with("member_id", json!("fed-computer:BAD")),
                "grant.local_statement_b64url",
            ),
            (
                "local-statement-with-asking-member",
                statement_with("asking_member_id", json!(format!("fed-computer:{PAIRED}"))),
                "grant.local_statement_b64url",
            ),
            (
                "local-statement-expired",
                statement_with("request_expires_at_ms", json!(NOW)),
                "grant.local_statement_b64url.request_expires_at_ms",
            ),
        ],
    )
    .await;
    let mut agent_v3 = statement();
    agent_v3["v"] = json!("ck-secret-use-statement/v3");
    agent_v3.as_object_mut().unwrap().remove("mode");
    let mut agent_v1 = agent_v3.clone();
    agent_v1["v"] = json!("ck-secret-use-statement/v1");
    agent_v1["use"] =
        json!({"host":"api.github.com","path_prefix":"/repos","location":"authorization_bearer"});
    let mut agent_v2 = agent_v1.clone();
    agent_v2["v"] = json!("ck-secret-use-statement/v2");
    agent_v2["asking_member_id"] = json!(format!("fed-computer:{PAIRED}"));
    let mut local_v2 = statement();
    local_v2["v"] = json!("ck-secret-local-use-statement/v2");
    local_v2["program"] = json!("sudo");
    local_v2["use"] = json!("sudo_password");
    local_v2["secret"] =
        json!({"name":"sudo-password","kind":"local_program","incarnation":"00".repeat(16)});
    local_v2["target"] = json!({"user":"root"});
    local_v2["command"] = json!("sudo example");
    local_v2["workdir"] = json!("/example");
    local_v2["purpose"] = json!("Example local approval");
    local_v2["expects"] = json!("Runs an example command");
    local_v2["undoable"] = json!("no");
    local_v2["durations"] = json!(["once"]);
    for (name, statement) in [
        ("legacy-agent-v1", agent_v1),
        ("legacy-agent-v2", agent_v2),
        ("legacy-agent-v3", agent_v3),
        ("local-program-v2", local_v2),
    ] {
        let body = set("local_statement_b64url", json!(encoded(&statement)));
        let exchange = capture(&f, &guards(), "consent.request", body).await;
        refused(
            &exchange,
            "elicitation_invalid_params",
            "grant.local_statement_b64url",
        );
        cases.push(json!({"case":name,"field":"grant.local_statement_b64url","exchange":exchange}));
    }
    cases
}

async fn vault_refiles_after_rejection() -> Value {
    let f = fixture().await;
    let phone = grant_card::phone();
    let file = capture(&f, &guards(), "consent.request", filing()).await;
    let original = id(&file);
    let mut params =
        json!({"elicitationId":original,"clientFeatures":features(FEATURE),"choiceId":"once"});
    // The sample vault trusts a different consent key than the key that signed this answer.
    signed_local(&mut params, "once", [9; 32]);
    let answer = capture(&f, &phone, "consent.answer", params).await;
    assert_eq!(answer["reply"]["result"]["ok"], true);
    let read = requester_get(&f, original).await;
    let result = &read["reply"]["result"];
    let bytes = |key| {
        URL_SAFE_NO_PAD
            .decode(result[key].as_str().unwrap())
            .unwrap()
    };
    let trusted = SigningKey::from_bytes((&[7; 32]).into()).unwrap();
    assert!(trusted
        .verifying_key()
        .verify(
            &bytes("secret_use_envelope_b64url"),
            &Signature::from_der(&bytes("secret_use_signature_b64url")).unwrap(),
        )
        .is_err());
    let mut new_statement = statement();
    new_statement["request_id"] = json!("01HF7YAT000000000000000002");
    let mut new_filing = filing();
    new_filing["grant"]["local_statement_b64url"] = json!(encoded(&new_statement));
    let fresh = capture(&f, &guards(), "consent.request", new_filing).await;
    let pending = capture(
        &f,
        &phone,
        "consent.get",
        json!({"elicitationId":id(&fresh),"clientFeatures":features(FEATURE)}),
    )
    .await;
    assert_ne!(id(&fresh), original);
    assert_eq!(pending["reply"]["result"]["state"], "pending");
    assert_eq!(
        f.stored_record(original).state,
        cingulate_store::State::Answered
    );
    assert!(outbox(&f).is_empty());
    json!({"file":file,"answer":answer,"requester_get":read,"fresh_filing":fresh,"fresh_get":pending})
}

pub async fn generate() -> BTreeMap<&'static str, Vec<u8>> {
    grant_card::vector_files(
        CORPUS,
        json!({"kind":CORPUS, "served":served_and_gating().await,
        "answers":answers(filing(), false).await,
        "without_an_hour":answers(filing_without_an_hour(), true).await, "signature_refusals":signature_refusals().await,
        "filing_refusals":invalid_filings().await, "vault_refiles_after_rejection":vault_refiles_after_rejection().await}),
    )
}
