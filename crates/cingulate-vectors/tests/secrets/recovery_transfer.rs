use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ck_cingulate::Stamp;
use serde_json::{json, Value};
use subc_client_rs::HandlerOutcome;
use subc_protocol::{peer::RouteBindPeer, Principal};

#[tokio::test]
async fn recovery_transfer_served_cards_regenerate_byte_for_byte() {
    let files = crate::recovery_transfer_served::generate().await;
    crate::whole_corpus::check(
        &crate::support::corpus(crate::recovery_transfer_served::CORPUS),
        files,
    );
}

#[tokio::test]
async fn recovery_transfer_owner_reads_regenerate_byte_for_byte() {
    let files = crate::recovery_transfer_served::generate_owner().await;
    crate::whole_corpus::check(
        &crate::support::corpus(crate::recovery_transfer_served::OWNER_CORPUS),
        files,
    );
}

use crate::{
    recovery_transfer::*,
    support::{vector, worker::principal, Fixture},
    watch_pending::Watch,
};

/// A pending revision is global even with only hidden changes. Strip just that
/// member; no card, count, text or error is masked in the comparison.
fn without_revision(mut reply: Value) -> Vec<u8> {
    if let Some(result) = reply.get_mut("result").and_then(Value::as_object_mut) {
        result.remove("revision");
    }
    serde_json::to_vec(&reply).unwrap()
}

async fn hidden_reads(f: &Fixture, empty: &Fixture, stamp: &Stamp, features: &[&str], id: &str) {
    let list = json!({"clientFeatures":features,"limit":1});
    assert_eq!(
        without_revision(raw(f, stamp, "consent.list_pending", list.clone()).await),
        without_revision(raw(empty, stamp, "consent.list_pending", list).await),
    );
    let mut rpc = vec![
        ("consent.get", get(id, features)),
        (
            "consent.get",
            json!({"elicitation_id":id,"clientFeatures":features}),
        ),
        ("consent.await", json!({"elicitation_id":id,"timeout_ms":0})),
        ("consent.withdraw", json!({"elicitation_id":id})),
        ("consent.detach", json!({"elicitation_id":id})),
        ("consent.release_inputs", json!({"elicitation_id":id})),
        ("consent.open_cards", json!({"ids":[id]})),
        (
            "consent.report_unverified",
            json!({"elicitation_id":id,"answer_seq":0,"code":"signature_invalid"}),
        ),
        (
            "consent.history",
            json!({"clientFeatures":features,"limit":1}),
        ),
        (
            "consent.history",
            json!({"clientFeatures":features,"answered_by":"person","limit":1}),
        ),
        (
            "consent.history",
            json!({"clientFeatures":features,"agent_id":"agent-alf","limit":1}),
        ),
    ];
    let mut allow = signed(id, 0);
    allow["clientFeatures"] = json!(features);
    for well_formed in [allow.clone(), answer(id, "decline", features)] {
        let reply = raw(f, stamp, "consent.answer", well_formed).await;
        if stamp.operator_surface {
            assert_eq!(reply["result"], json!({"ok":false,"code":"not_found"}));
        } else {
            assert!(reply.get("result").is_none(), "{reply}");
        }
    }
    rpc.extend([
        ("consent.answer", allow.clone()),
        ("consent.answer", answer(id, "decline", features)),
        ("consent.answer", answer(id, "allow", features)),
    ]);
    for (field, value) in [
        ("envelope_b64url", json!(123)),
        ("signature_b64url", Value::Null),
        ("userPresence", json!("verified")),
        ("grantSignature", json!({})),
        ("clientFeatures", json!([false])),
        ("choiceId", Value::Null),
    ] {
        let mut malformed = allow.clone();
        malformed[field] = value;
        rpc.push(("consent.answer", malformed));
    }
    for (method, params) in rpc {
        assert_eq!(
            raw_bytes(f, stamp, method, params.clone()).await,
            raw_bytes(empty, stamp, method, params.clone()).await,
            "{method} {params}"
        );
    }
}

async fn invisible(stamp: Stamp, features: &[&str], local_desktop: bool) {
    let f = fixture().await;
    let empty = fixture().await;
    let mut watch = Watch::open(&f.handler, &stamp, json!({"clientFeatures":features}));
    let mut control = Watch::open(&empty.handler, &stamp, json!({"clientFeatures":features}));
    if stamp.operator_surface {
        assert_eq!(watch.next().await, control.next().await);
    }

    let first = file(&f, filing(0, &[PHONE], local_desktop)).await;
    hidden_reads(&f, &empty, &stamp, features, &first).await;
    if stamp.operator_surface {
        watch.quiet().await;
    }
    let answered = f.ok(&phone(), "consent.answer", signed(&first, 0)).await;
    assert_eq!(answered["ok"], true);
    hidden_reads(&f, &empty, &stamp, features, &first).await;
    if stamp.operator_surface {
        watch.quiet().await;
    }

    let withdrawn = file(&f, filing(1, &[PHONE], local_desktop)).await;
    f.ok(
        &vault(),
        "consent.withdraw",
        json!({"elicitation_id":withdrawn}),
    )
    .await;
    hidden_reads(&f, &empty, &stamp, features, &withdrawn).await;
    if stamp.operator_surface {
        watch.quiet().await;
    }

    let mut expires = filing(0, &[PHONE], local_desktop);
    let statement = &mut expires["vault_recovery_transfer"]["statement_b64url"];
    let mut changed = statement_value(statement);
    changed["request_id"] = json!("0f".repeat(16));
    *statement = encode(&changed);
    expires["dedup_key"] = changed["request_id"].clone();
    let expired = file(&f, expires).await;
    f.clock.set(END);
    empty.clock.set(END);
    f.handler.timer_tick().await.unwrap();
    hidden_reads(&f, &empty, &stamp, features, &expired).await;
    if stamp.operator_surface {
        watch.quiet().await;
    }
    let finish = |watch: &Watch| {
        if stamp.operator_surface {
            watch.unsubscribe();
        }
    };
    finish(&watch);
    finish(&control);
    match (watch.outcome().await, control.outcome().await) {
        (HandlerOutcome::Streamed, HandlerOutcome::Streamed) => assert!(stamp.operator_surface),
        (got, absent) => assert_eq!(error_wire(got), error_wire(absent)),
    }
}

fn encode(value: &Value) -> Value {
    json!(URL_SAFE_NO_PAD.encode(serde_jcs::to_vec(value).unwrap()))
}

fn statement_value(encoded: &Value) -> Value {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(encoded.as_str().unwrap()).unwrap()).unwrap()
}

macro_rules! hidden {
    ($name:ident, $stamp:expr, $features:expr, $local:expr) => {
        #[tokio::test]
        async fn $name() {
            invisible($stamp, $features, $local).await;
        }
    };
}

hidden!(
    an_unlisted_phone_observes_no_recovery_transfer,
    paired("phone", OTHER, "production"),
    &FEATURES,
    true
);
hidden!(
    a_listed_phone_without_served_time_observes_no_recovery_transfer,
    phone(),
    &[FEATURE],
    true
);
hidden!(
    a_listed_phone_without_the_feature_observes_no_recovery_transfer,
    phone(),
    &["served-time"],
    true
);
hidden!(
    a_listed_development_phone_observes_no_recovery_transfer,
    paired("phone", PHONE, "development"),
    &FEATURES,
    true
);
hidden!(
    a_paired_desktop_observes_no_recovery_transfer_even_when_listed,
    paired("app", PHONE, "production"),
    &FEATURES,
    true
);
hidden!(
    a_simulator_observes_no_recovery_transfer_even_when_listed,
    paired("sim", PHONE, "production"),
    &FEATURES,
    true
);
hidden!(
    local_alfonso_observes_no_recovery_transfer_when_local_is_false,
    local(),
    &FEATURES,
    false
);
hidden!(
    an_unsigned_local_program_observes_no_recovery_transfer,
    bind("cli", Principal::Direct, RouteBindPeer::new()),
    &FEATURES,
    true
);
hidden!(
    a_module_relay_observes_no_recovery_transfer,
    paired("computer", PHONE, "production"),
    &FEATURES,
    true
);

fn code(reply: &Value) -> &str {
    reply["code"].as_str().expect("refusal code")
}

async fn vault_reads(f: &Fixture, id: &str, envelope: &Value, signature: &Value, route: &Value) {
    for (method, params) in [
        ("consent.get", json!({"elicitation_id":id})),
        (
            "consent.get",
            json!({"elicitation_id":id,"all_scopes":true}),
        ),
        ("consent.await", json!({"elicitation_id":id,"timeout_ms":0})),
        (
            "consent.await",
            json!({"elicitation_id":id,"timeout_ms":0,"all_scopes":true}),
        ),
        ("consent.answers", json!({"since":0})),
        ("consent.answers", json!({"since":0,"all_scopes":true})),
    ] {
        let reply = f.ok(&vault(), method, params).await;
        let record = if method == "consent.answers" {
            &reply["records"][0]
        } else {
            &reply
        };
        assert_eq!(&record["envelope_b64url"], envelope, "{method}");
        assert_eq!(&record["signature_b64url"], signature, "{method}");
        assert_eq!(&record["answered_route"], route, "{method}");
        assert!(record.get("recovery_transfer_answer").is_none(), "{method}");
        assert_eq!(record["elicitation_id"], id);
    }
}

#[tokio::test]
async fn the_first_of_two_concurrent_answers_wins_and_exact_replay_after_expiry_is_idempotent() {
    let f = fixture().await;
    let id = file(&f, filing(0, &[PHONE], true)).await;
    let mobile = phone();
    let desktop = local();
    let yes = signed(&id, 0);
    let no = answer(&id, "decline", &FEATURES);
    let (a, b) = tokio::join!(
        f.ok(&mobile, "consent.answer", yes.clone()),
        f.ok(&desktop, "consent.answer", no.clone()),
    );
    let (winner, won, sent, route) = if a["ok"] == true {
        assert_eq!(b["code"], "conflict");
        (
            &mobile,
            &a,
            yes,
            json!({"kind":"phone","device":PHONE,"build":"production"}),
        )
    } else {
        assert_eq!(a["code"], "conflict");
        (&desktop, &b, no, json!({"kind":"local_desktop"}))
    };
    assert_eq!(won["alreadyAnswered"], false);
    let read = f.ok(winner, "consent.get", get(&id, &FEATURES)).await;
    assert_eq!(read["state"], "answered");
    if sent["choiceId"] == "allow" {
        assert_eq!(
            read["vaultRecoveryTransfer"]["envelope_sha256"],
            vector(STATEMENTS, "envelopes.json")["cases"][0]["sha256"]
        );
    } else {
        assert!(read["vaultRecoveryTransfer"]
            .get("envelope_sha256")
            .is_none());
    }
    // Neither side's app gets the signed bytes of the other.
    for (app, params) in [
        (&mobile, get(&id, &FEATURES)),
        (&desktop, get(&id, &FEATURES)),
    ] {
        let read = f.ok(app, "consent.get", params).await.to_string();
        for private in [
            "answeredRoute",
            "recoveryTransferAnswer",
            "envelope_b64url",
            "signature",
        ] {
            assert!(!read.contains(private), "{private}: {read}");
        }
    }
    vault_reads(
        &f,
        &id,
        &sent["envelope_b64url"],
        &sent["signature_b64url"],
        &route,
    )
    .await;
    f.clock.set(END + 1);
    let before = f.rows();
    let repeated = f.ok(winner, "consent.answer", sent.clone()).await;
    assert_eq!(repeated["alreadyAnswered"], true);
    assert_eq!(f.rows(), before);
    let mut changed = sent;
    changed["tap"] = json!(true);
    assert_eq!(
        f.ok(winner, "consent.answer", changed).await["code"],
        "conflict"
    );
}

#[tokio::test]
async fn only_the_vault_gets_the_exact_local_allow_and_its_stamped_route_after_restart() {
    let mut f = fixture().await;
    let id = file(&f, filing(1, &[PHONE], true)).await;
    f.clock.set(END - 1);
    let sent = signed(&id, 1);
    let allowed = f.ok(&local(), "consent.answer", sent.clone()).await;
    assert_eq!(allowed["ok"], true);
    assert_eq!(
        allowed["elicitation"]["vaultRecoveryTransfer"]["envelope_sha256"],
        vector(STATEMENTS, "envelopes.json")["cases"][1]["sha256"]
    );
    assert_eq!(allowed["elicitation"]["answeredSurface"], "operator_app");
    f.restart(None).await;
    f.clock.set(END + 1);
    vault_reads(
        &f,
        &id,
        &sent["envelope_b64url"],
        &sent["signature_b64url"],
        &json!({"kind":"local_desktop"}),
    )
    .await;
    assert_eq!(
        f.ok(&local(), "consent.answer", sent).await["alreadyAnswered"],
        true
    );
}

#[tokio::test]
async fn unsigned_decline_wins_without_an_envelope_digest() {
    let f = fixture().await;
    let id = file(&f, filing(0, &[PHONE], true)).await;
    let declined = f
        .ok(
            &phone(),
            "consent.answer",
            answer(&id, "decline", &FEATURES),
        )
        .await;
    assert_eq!(declined["alreadyAnswered"], false);
    let read = f.ok(&phone(), "consent.get", get(&id, &FEATURES)).await;
    assert_eq!(read["answeredDevice"], PHONE);
    assert!(read["vaultRecoveryTransfer"]
        .get("envelope_sha256")
        .is_none());
    assert_eq!(
        f.ok(&phone(), "consent.answer", signed(&id, 0)).await["code"],
        "conflict"
    );
    vault_reads(
        &f,
        &id,
        &Value::Null,
        &Value::Null,
        &json!({"kind":"phone","device":PHONE,"build":"production"}),
    )
    .await;
}

#[tokio::test]
async fn every_invalid_eligible_answer_leaves_the_card_open_and_the_database_unchanged() {
    let f = fixture().await;
    let id = file(&f, filing(0, &[PHONE], true)).await;
    let mut cases = vec![
        answer(&id, "allow", &FEATURES),
        answer(&id, "maybe", &FEATURES),
    ];
    for (field, value) in [
        ("envelope_b64url", Value::Null),
        ("signature_b64url", json!(123)),
        ("signature_b64url", json!("MAYCAQACAQA=")),
        ("signature_b64url", json!("AQ")),
        ("grantListSignature", json!({})),
        ("tap", json!(true)),
        ("userPresence", json!("verified")),
        ("choiceId", json!("decline")),
    ] {
        let mut bad = signed(&id, 0);
        bad[field] = value;
        cases.push(bad);
    }
    let originals = vector(STATEMENTS, "refusals.json");
    for case in originals["cases"]["envelopes"].as_array().unwrap() {
        let mut bad = signed(&id, 0);
        bad["envelope_b64url"] = case["envelope_b64url"].clone();
        cases.push(bad);
    }
    for (field, value) in [
        ("issued_at_ms", json!(NOW + 120_001)),
        ("device_fingerprint", json!(OTHER)),
    ] {
        let mut bad = signed(&id, 0);
        let mut envelope = statement_value(&bad["envelope_b64url"]);
        envelope[field] = value;
        bad["envelope_b64url"] = encode(&envelope);
        cases.push(bad);
    }
    let before = f.rows();
    for bad in cases {
        let refused = raw(&f, &phone(), "consent.answer", bad.clone()).await;
        assert_eq!(code(&refused), "elicitation_invalid_answer", "{bad}");
        assert_eq!(f.rows(), before);
        assert_eq!(
            f.ok(&phone(), "consent.get", get(&id, &FEATURES)).await["state"],
            "pending"
        );
    }
    f.clock.set(END);
    let expired = raw(&f, &phone(), "consent.answer", signed(&id, 0)).await;
    assert_eq!(code(&expired), "elicitation_expired");
    assert_eq!(f.rows(), before);
}

#[tokio::test]
async fn filing_is_closed_and_only_the_unscoped_vault_can_file() {
    let f = fixture().await;
    let valid = filing(0, &[PHONE], true);
    let mut scoped = vault();
    scoped.carried_agent_id = "agent-alf".into();
    for who in [
        &phone(),
        &local(),
        &scoped,
        &bind("module", principal("plexus"), RouteBindPeer::new()),
    ] {
        assert_eq!(
            code(&raw(&f, who, "consent.request", valid.clone()).await),
            "elicitation_requester_refused"
        );
    }
    let mut errors = Vec::new();
    for key in ["dedup_key", "vault_recovery_transfer"] {
        let mut bad = valid.clone();
        bad.as_object_mut().unwrap().remove(key);
        errors.push(bad);
    }
    for key in ["statement_b64url", "eligible_devices", "local_desktop"] {
        let mut bad = valid.clone();
        bad["vault_recovery_transfer"]
            .as_object_mut()
            .unwrap()
            .remove(key);
        errors.push(bad);
    }
    for (field, value) in [
        ("statement_b64url", json!(123)),
        ("statement_b64url", json!("?")),
        ("eligible_devices", json!(false)),
        ("eligible_devices", json!([PHONE, PHONE])),
        ("eligible_devices", json!([OTHER, PHONE])),
        ("eligible_devices", json!(["a"])),
        ("eligible_devices", json!([PHONE.to_uppercase()])),
        (
            "eligible_devices",
            json!((0..33).map(|id| format!("{id:032x}")).collect::<Vec<_>>()),
        ),
        ("local_desktop", json!("true")),
        ("unexpected", json!(false)),
    ] {
        let mut bad = valid.clone();
        bad["vault_recovery_transfer"][field] = value;
        errors.push(bad);
    }
    for (key, value) in [
        ("expires_in_ms", json!(1000)),
        ("require_presence", json!(false)),
        ("dedup_key", json!(OTHER)),
        ("title", json!("Untrusted title")),
        ("no_answer", json!("Untrusted")),
        ("unexpected", Value::Null),
        ("everyday", json!(false)),
    ] {
        let mut bad = valid.clone();
        bad[key] = value;
        errors.push(bad);
    }
    errors.push(filing(0, &[], false));
    for bad in errors {
        assert_eq!(
            code(&raw(&f, &vault(), "consent.request", bad.clone()).await),
            "elicitation_invalid_request",
            "{bad}"
        );
    }
    assert!(f.rows()[0].is_empty());
    f.clock.set(NOW - 120_001);
    assert_eq!(
        code(&raw(&f, &vault(), "consent.request", valid.clone()).await),
        "elicitation_invalid_request"
    );
    f.clock.set(END);
    assert_eq!(
        code(&raw(&f, &vault(), "consent.request", valid).await),
        "elicitation_expired"
    );
}

#[tokio::test]
async fn identical_filings_keep_the_original_card_and_modified_filings_conflict_even_after_settlement(
) {
    let f = fixture().await;
    let original = filing(0, &[PHONE], true);
    let id = file(&f, original.clone()).await;
    let mut statement = original.clone();
    let raw_statement = &mut statement["vault_recovery_transfer"]["statement_b64url"];
    let mut value = statement_value(raw_statement);
    value["sender"]["name"] = json!("Birch");
    *raw_statement = encode(&value);
    for after in [false, true] {
        if after {
            f.ok(
                &phone(),
                "consent.answer",
                answer(&id, "decline", &FEATURES),
            )
            .await;
            f.clock.set(END + 1);
        }
        let before = f.rows();
        assert_eq!(file(&f, original.clone()).await, id);
        for modified in [
            statement.clone(),
            filing(0, &[OTHER], true),
            filing(0, &[PHONE], false),
        ] {
            assert_eq!(
                code(&raw(&f, &vault(), "consent.request", modified).await),
                "elicitation_request_conflict"
            );
        }
        assert_eq!(f.rows(), before);
    }
}

#[tokio::test]
async fn the_vault_finds_a_filing_by_its_key_when_the_reply_was_lost() {
    let f = fixture().await;
    let filed = filing(0, &[], true);
    let by_key = json!({"dedup_key":filed["dedup_key"]});
    assert_eq!(
        code(&raw(&f, &vault(), "consent.get", by_key.clone()).await),
        "elicitation_not_found"
    );
    let id = file(&f, filed.clone()).await;
    for state in ["pending", "answered"] {
        let found = f.ok(&vault(), "consent.get", by_key.clone()).await;
        assert_eq!(found["elicitation_id"], id);
        assert_eq!(found["state"], state);
        for member in ["kind", "dedup_key", "vault_recovery_transfer"] {
            assert_eq!(found[member], filed[member], "{state}: {member}");
        }
        assert_eq!(
            found["vault_recovery_transfer"]["eligible_devices"],
            json!([])
        );
        let decline = answer(&id, "decline", &FEATURES);
        f.ok(&local(), "consent.answer", decline).await;
    }
    // Nobody else learns that there is one.
    let other = bind("module", principal("plexus"), RouteBindPeer::new());
    assert_eq!(
        code(&raw(&f, &other, "consent.get", by_key).await),
        "elicitation_not_found"
    );
}

#[tokio::test]
async fn the_opening_ring_uses_only_vault_text_and_named_targets_and_never_queues_an_outcome_pointer(
) {
    let f = fixture().await;
    let coordination = bind("core", principal("prefrontal"), RouteBindPeer::new());
    let id = file(&f, filing(0, &[PHONE], false)).await;
    assert_eq!(
        f.queued_notices(),
        vec![json!({"elicitation_id":id,"purpose":"escalated","fields":{
        "card_kind":"consent", "subject":"Credential Vault", "expires_at_ms":END,
        "phone_only":true, "devices":[PHONE], "local_desktop":false}})]
    );
    let open = json!({"ids":[id]});
    assert_eq!(
        f.ok(&coordination, "consent.open_cards", open.clone())
            .await,
        json!({"open":[{"id":id,"expires_at_ms":END}]})
    );
    for who in [&local(), &phone(), &vault()] {
        assert!(raw(&f, who, "consent.open_cards", open.clone())
            .await
            .get("result")
            .is_none());
    }
    f.ok(
        &phone(),
        "consent.answer",
        answer(&id, "decline", &FEATURES),
    )
    .await;
    assert_eq!(
        f.ok(&coordination, "consent.open_cards", open).await,
        json!({"open":[]})
    );
    assert_eq!(
        f.ok(&coordination, "consent.outcomes", json!({"since":0}))
            .await["records"],
        json!([])
    );
    assert_eq!(
        f.sql()
            .query_row("SELECT count(*) FROM card_settled_outbox", [], |row| row
                .get::<_, u64>(0))
            .unwrap(),
        0
    );
    assert_eq!(f.queued_notices().len(), 1);
}

#[tokio::test]
async fn scoped_app_features_never_counts_a_paired_desktop_or_development_phone_as_eligible() {
    let f = fixture().await;
    for who in [
        &local(),
        &phone(),
        &paired("app", OTHER, "production"),
        &paired("phone", &"b".repeat(32), "development"),
    ] {
        f.ok(
            who,
            "consent.list_pending",
            json!({"clientFeatures":FEATURES}),
        )
        .await;
    }
    for (targets, want) in [
        (
            json!({"devices":[PHONE, OTHER, "b".repeat(32)],"local_desktop":true}),
            json!([{"kind":"phone","lacks":[]},{"kind":"desktop","lacks":[]}]),
        ),
        (
            json!({"devices":[PHONE],"local_desktop":false}),
            json!([{"kind":"phone","lacks":[]}]),
        ),
        (
            json!({"local_desktop":true}),
            json!([{"kind":"desktop","lacks":[]}]),
        ),
        (json!({"local_desktop":false}), json!([])),
    ] {
        let mut query = targets;
        query["features"] = json!(FEATURES);
        let reply = f.ok(&vault(), "consent.app_features", query).await;
        let mut apps = reply["apps"].as_array().unwrap().clone();
        apps.sort_by_key(|app| app["kind"] != "phone");
        assert_eq!(json!(apps), want);
    }
    let development = paired("phone", PHONE, "development");
    f.ok(
        &development,
        "consent.list_pending",
        json!({"clientFeatures":FEATURES}),
    )
    .await;
    assert_eq!(
        f.ok(
            &vault(),
            "consent.app_features",
            json!({"devices":[PHONE],"features":FEATURES})
        )
        .await["apps"],
        json!([])
    );
}

#[tokio::test]
async fn history_omits_private_entries_before_the_page_counts_and_matches_the_signed_details() {
    let f = fixture().await;
    let ordinary = f
        .request(&crate::support::owner(), crate::support::app_body())
        .await;
    let public = f
        .ok(
            &phone(),
            "consent.answer",
            answer(&ordinary, "deny", &FEATURES),
        )
        .await;
    assert_eq!(public["ok"], true);
    f.clock.set(NOW + 1000);
    let id = file(&f, filing(0, &[PHONE], true)).await;
    f.ok(&phone(), "consent.answer", signed(&id, 0)).await;
    let query = json!({"clientFeatures":FEATURES,"answered_by":"person","limit":1});
    let page = f
        .ok(
            &paired("phone", OTHER, "production"),
            "consent.history",
            query.clone(),
        )
        .await;
    assert_eq!(page["entries"].as_array().unwrap().len(), 1);
    assert_eq!(page["entries"][0]["id"], ordinary);
    assert!(page.get("next_before").is_none());
    let page = f.ok(&local(), "consent.history", query).await;
    assert!(page["next_before"].is_string());
    let entry = &page["entries"][0];
    assert_eq!(entry["id"], id);
    assert_eq!(
        entry["prompt"],
        "Give the recovery key of Café Oak to Lake Desk 🦆?"
    );
    assert_eq!(entry["facts"][0]["value"], "Café Oak (…5abc782d)");
    assert_eq!(entry["choice"]["answer"], "Allowed");
    assert!(entry["choice"].get("standing").is_none());
    assert!(entry.get("onlyFor").is_none());
    assert_eq!(
        f.history_entry(&id)["only_for"],
        json!({"devices":[PHONE],"local_desktop":true})
    );
}

#[tokio::test]
async fn every_recovery_transfer_text_matches_its_registered_phrase() {
    let f = fixture().await;
    for (sample, sender, receiver, from, to) in [
        (0, "Café Oak", "Lake Desk 🦆", "…5abc782d", "…747a14d6"),
        (
            1,
            "Café Oak",
            "Café Oak",
            "9a1b770246dc582398a10d395abc782d",
            "cc397b399340c1ac6b296d735abc782d",
        ),
    ] {
        let id = file(&f, filing(sample, &[], true)).await;
        let card = f.ok(&local(), "consent.get", get(&id, &FEATURES)).await;
        let list = ck_cingulate::causes::list();
        let words = &card["words"];
        let check = |text: &Value, phrase: &Value, expected: &str, code: &str, values: Value| {
            assert_eq!(text, expected);
            assert_eq!(phrase["code"], code);
            assert_eq!(phrase["values"], values);
            let phrase = cortexkit_causes::Text::from_json(phrase).unwrap();
            list.allows_text(&phrase).unwrap();
        };
        let fixed = |text: &Value, phrase: &Value, expected: &str, code: &str| {
            check(text, phrase, expected, code, Value::Null)
        };
        fixed(
            &card["title"],
            &words["title"],
            "Recovery key for another computer",
            "recovery_transfer",
        );
        fixed(
            &card["target"]["label"],
            &words["target"]["label"],
            "Recovery key for another computer",
            "recovery_transfer",
        );
        check(
            &card["prompt"],
            &words["prompt"],
            &format!("Give the recovery key of {sender} to {receiver}?"),
            "give_recovery_key_question",
            json!({"sender":sender,"receiver":receiver}),
        );
        for (index, label, label_code, text, value_code, values) in [
            (
                0,
                "From",
                "recovery_transfer_from",
                format!("{sender} ({from})"),
                "computer_with_id",
                json!({"computer":sender,"id":from}),
            ),
            (
                1,
                "To",
                "recovery_transfer_to",
                format!("{receiver} ({to})"),
                "computer_with_id",
                json!({"computer":receiver,"id":to}),
            ),
            (
                2,
                "What it opens",
                "recovery_transfer_opens",
                "Any cloud backup or copy of a vault that this key protects, including keys in it that are kept on one computer only".into(),
                "recovery_key_opens",
                Value::Null,
            ),
            (
                3,
                "Later",
                "recovery_transfer_later",
                format!("Removing {receiver} doesn't take the key back"),
                "recovery_key_stays",
                json!({"receiver":receiver}),
            ),
        ] {
            fixed(
                &card["facts"][index]["label"],
                &words["facts"][index]["label"],
                label,
                label_code,
            );
            check(
                &card["facts"][index]["value"],
                &words["facts"][index]["value"],
                &text,
                value_code,
                values,
            );
        }
        assert_eq!(card["facts"].as_array().unwrap().len(), 4);
        for (index, choice, text, code) in [
            (0, "allow", "Give recovery key", "give_recovery_key"),
            (1, "decline", "Decline", "decline"),
        ] {
            assert_eq!(card["options"][index]["id"], choice);
            fixed(
                &card["options"][index]["label"],
                &words["options"][choice]["label"],
                text,
                code,
            );
        }
        assert_eq!(card["default"], "decline");
        assert_eq!(card["onExpiry"], "deny");
        assert!(card.get("requirePresence").is_none());
    }
}

#[tokio::test]
async fn restored_history_keeps_named_phones_but_not_another_computers_local_alfonso() {
    use cingulate_store::{
        restore::{Backup, Origin},
        ConsentStore, HistoryFilter, RecoveryTransferRoute,
    };

    let f = fixture().await;
    let id = file(&f, filing(0, &[PHONE], true)).await;
    f.ok(&phone(), "consent.answer", signed(&id, 0)).await;
    let source = f.sql();
    let backup = Backup::read(&source).unwrap();
    for (origin, local_can_read) in [
        (Origin::Here { read_at_ms: NOW }, true),
        (
            Origin::Elsewhere {
                machine_id: None,
                name: "Another computer",
                read_at_ms: NOW,
            },
            false,
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let descriptor = crate::support::descriptor(&dir.path().join("restore.sqlite"));
        let (live, _) = ConsentStore::open(&descriptor, NOW).unwrap();
        let counts = live.restore_backup(&backup, &origin, NOW).unwrap();
        assert_eq!(counts.answers, 0);
        assert_eq!(counts.answers_here, 0);
        assert_eq!(live.kept_answers().unwrap(), 0);
        for (reader, visible) in [
            (RecoveryTransferRoute::LocalDesktop, local_can_read),
            (
                RecoveryTransferRoute::Phone {
                    device: PHONE.into(),
                },
                true,
            ),
            (
                RecoveryTransferRoute::Phone {
                    device: OTHER.into(),
                },
                false,
            ),
        ] {
            let entries = live
                .history_for(HistoryFilter::default(), None, 1, Some(&reader))
                .unwrap()
                .entries;
            assert_eq!(entries.len(), usize::from(visible));
        }
    }
}

#[tokio::test]
async fn each_key_answers_only_on_its_own_route() {
    let f = fixture().await;
    // The first recorded envelope names the phone, the second the giving computer's Alfonso.
    for (case, stranger, named) in [(0, local(), phone()), (1, phone(), local())] {
        f.clock.set(NOW);
        let id = file(&f, filing(case, &[PHONE], true)).await;
        // Late enough for the time in both envelopes.
        f.clock.set(END - 1);
        let refused = raw(&f, &stranger, "consent.answer", signed(&id, case)).await;
        assert_eq!(code(&refused), "elicitation_invalid_answer");
        let card = f.ok(&stranger, "consent.get", get(&id, &FEATURES)).await;
        assert_eq!(card["state"], "pending");
        let accepted = f.ok(&named, "consent.answer", signed(&id, case)).await;
        assert_eq!(accepted["ok"], true);
    }
}

#[tokio::test]
async fn a_windows_key_can_sign_with_rsa() {
    let f = fixture().await;
    let id = file(&f, filing(1, &[], true)).await;
    f.clock.set(END - 1);
    let mut yes = signed(&id, 1);
    let signature = URL_SAFE_NO_PAD.encode([7; 256]);
    yes["signature_b64url"] = json!(signature);
    assert_eq!(f.ok(&local(), "consent.answer", yes).await["ok"], true);
    let read = f
        .ok(&vault(), "consent.get", json!({"elicitation_id":id}))
        .await;
    assert_eq!(read["signature_b64url"], signature);
}

/// A finished transfer and, after it, one ordinary answer. Returns the ids.
async fn transfer_then_ordinary(f: &Fixture) -> (String, String) {
    let hidden = file(f, filing(0, &[PHONE], true)).await;
    f.ok(&phone(), "consent.answer", signed(&hidden, 0)).await;
    f.clock.set(NOW + 1000);
    let ordinary = f
        .request(&crate::support::owner(), crate::support::app_body())
        .await;
    let no = answer(&ordinary, "deny", &FEATURES);
    assert_eq!(f.ok(&phone(), "consent.answer", no).await["ok"], true);
    (hidden, ordinary)
}

#[tokio::test]
async fn a_hidden_entry_at_the_end_does_not_promise_another_page() {
    let f = fixture().await;
    let (hidden, ordinary) = transfer_then_ordinary(&f).await;
    let query = json!({"clientFeatures":FEATURES,"limit":1});
    for (reader, more) in [
        (paired("phone", OTHER, "production"), false),
        (phone(), true),
    ] {
        let page = f.ok(&reader, "consent.history", query.clone()).await;
        assert_eq!(page["entries"].as_array().unwrap().len(), 1);
        assert_eq!(page["entries"][0]["id"], ordinary);
        assert_eq!(page.get("next_before").is_some(), more);
    }
    let page = f
        .ok(
            &phone(),
            "consent.history",
            json!({"clientFeatures":FEATURES}),
        )
        .await;
    assert_eq!(page["entries"][1]["id"], hidden);
}

#[tokio::test]
async fn deleting_the_history_counts_only_what_the_device_could_see() {
    for (reader, seen) in [(paired("phone", OTHER, "production"), 1), (phone(), 2)] {
        let f = fixture().await;
        transfer_then_ordinary(&f).await;
        let sure = json!({"clientFeatures":FEATURES,"userPresence":"verified"});
        let reply = f.ok(&reader, "consent.history_delete", sure).await;
        assert_eq!(reply, json!({"deleted":seen}));
        let left = f
            .ok(
                &phone(),
                "consent.history",
                json!({"clientFeatures":FEATURES}),
            )
            .await;
        assert_eq!(left["entries"].as_array().unwrap().len(), 1);
        assert_eq!(left["entries"][0]["kind"], "history_deleted");
    }
}
