use crate::support;
use crate::watch_pending;

use std::{collections::BTreeMap, fs};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ck_cingulate::Stamp;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{HandlerOutcome, RouteBindRequest, RouteHandle};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    BindIdentity, Principal, RouteTarget,
};
use support::{corpus, worker::principal, Fixture};
use watch_pending::{Watch, INSTANCE};

const UPSTREAM: &str = "vault-access-approval-vectors-v1";
const SERVED: &str = "vault-access-cards-served-v1";
const FEATURE: &str = "vault-access-approval";
const NOW: i64 = 4_000_000_000_000;
const LIFETIME: i64 = 3_600_000;

fn vectors(file: &str) -> Value {
    serde_json::from_slice(&fs::read(corpus(UPSTREAM).join(file)).unwrap()).unwrap()
}

fn named<'a>(list: &'a Value, name: &str) -> &'a Value {
    list.as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == name)
        .unwrap_or_else(|| panic!("missing vector {name}"))
}

fn bind(harness: &str, principal: Principal, peer: RouteBindPeer) -> Stamp {
    Stamp::from_bind(
        &RouteBindRequest::new(
            RouteHandle::detached(1, 1),
            RouteTarget::ManagementSurface {
                module_id: "cingulate".into(),
            },
            BindIdentity::new(harness, "unused-session"),
        )
        .with_principal(principal)
        .with_peer(peer),
    )
}

fn filer(module: &str) -> Stamp {
    bind(module, principal(module), RouteBindPeer::new())
}

fn phone(cases: &Value, build: Option<&str>) -> Stamp {
    let fingerprint = cases["phone_fingerprint"].as_str().unwrap();
    bind(
        &format!("fed-phone:{fingerprint}"),
        principal("callosum"),
        RouteBindPeer::new().with_peer_build(build.map(str::to_owned)),
    )
}

fn desktop(app: &str) -> Stamp {
    bind(
        "desktop",
        Principal::Direct,
        RouteBindPeer::new().with_operator_app(Some(OperatorApp::new(app, 5))),
    )
}

fn filing(statement_b64url: &Value) -> Value {
    json!({"kind":"vault_access", "vault_access":{"statement_b64url":statement_b64url}})
}

fn encode(statement: &Value) -> Value {
    json!(URL_SAFE_NO_PAD.encode(serde_jcs::to_vec(statement).unwrap()))
}

fn answer(id: &str, choice: &str) -> Value {
    json!({"elicitationId":id,"choiceId":choice,"clientFeatures":[FEATURE]})
}

async fn replay(f: &Fixture, owner: &Stamp, outgoing: &Value, name: &str) -> Value {
    let call = named(outgoing, name);
    f.ok(
        owner,
        call["method"].as_str().unwrap(),
        call["params"].clone(),
    )
    .await
}

fn matches_fixture(actual: &Value, expected: &Value, id: &str) {
    for (field, value) in expected.as_object().unwrap() {
        if field == "elicitation_id" {
            assert_eq!(actual[field], id);
        } else {
            assert_eq!(&actual[field], value, "record field {field}");
        }
    }
}

#[tokio::test]
async fn flagged_vault_access_accepts_only_the_verified_phone_mark_on_approval() {
    let cases = vectors("cases.json");
    let f = Fixture::open(None).await;
    f.clock.set(cases["now_ms"].as_i64().unwrap());
    let sample = named(&cases["statements"], "grant_with_computer");
    let mut params = filing(&sample["statement_b64url"]);
    params["require_presence"] = json!(true);
    let id = f.request(&filer("claustrum"), params).await;
    let phone = phone(&cases, Some("production"));
    let mut allow = answer(&id, "allow");
    let refused = f.ok(&phone, "consent.answer", allow.clone()).await;
    assert_eq!(refused["code"], "elicitation_presence_required");
    allow["userPresence"] = json!("verified");
    let reply = f.ok(&phone, "consent.answer", allow).await;
    assert_eq!(reply["ok"], true);
    assert_eq!(reply["elicitation"]["presence"], "verified");
}

#[tokio::test]
async fn replay_claustrum_vault_access_calls() {
    let cases = vectors("cases.json");
    let outgoing = &cases["outgoing"];
    assert_eq!(outgoing.as_array().unwrap().len(), 6);
    let fixtures = vectors("contract-fixtures.json");
    let expected = |name| &named(&fixtures["fixtures"], name)["reply"];
    let f = Fixture::open(None).await;
    f.clock.set(cases["now_ms"].as_i64().unwrap());
    let owner = filer("claustrum");
    let phone = phone(&cases, Some("production"));

    let (reply, duplicate) = tokio::join!(
        replay(&f, &owner, outgoing, "consent_request_grant"),
        replay(&f, &owner, outgoing, "consent_request_grant"),
    );
    assert_eq!(reply, duplicate);
    let id = reply["elicitation_id"].as_str().unwrap();
    matches_fixture(&reply, expected("filing_reply"), id);
    let withdraw = named(outgoing, "consent_withdraw");
    let withdrawn_body = &expected("withdraw_result")["vault_access"]["statement_b64url"];
    let withdrawn = f.request(&owner, filing(withdrawn_body)).await;
    let declined = f
        .request(
            &owner,
            filing(&expected("decline_record")["vault_access"]["statement_b64url"]),
        )
        .await;
    f.clock.set(NOW + 60_000);
    assert_eq!(
        replay(&f, &owner, outgoing, "consent_request_grant").await,
        reply
    );
    assert_eq!(
        f.ok(&phone, "consent.answer", answer(id, "allow")).await["ok"],
        true
    );
    assert_eq!(
        f.ok(&phone, "consent.answer", answer(id, "allow")).await["alreadyAnswered"],
        true
    );
    assert_eq!(
        f.ok(&phone, "consent.answer", answer(id, "decline")).await["code"],
        "conflict"
    );

    // Three large, valid statements force real pagination at cursor 3.
    let sample = named(&cases["statements"], "grant_with_computer");
    let mut statement: Value =
        serde_json::from_str(sample["statement_utf8"].as_str().unwrap()).unwrap();
    for n in 1..=3 {
        statement["grants"][0]["selector"] = json!(format!("{n}{}", "x".repeat(800_000)));
        let large = f.request(&owner, filing(&encode(&statement))).await;
        assert_eq!(
            f.ok(&phone, "consent.answer", answer(&large, "decline"))
                .await["ok"],
            true
        );
    }
    let other_withdrawn = f
        .request(
            &owner,
            filing(&named(&cases["statements"], "grant_without_computer")["statement_b64url"]),
        )
        .await;
    f.ok(
        &owner,
        "consent.withdraw",
        json!({"elicitation_id":other_withdrawn}),
    )
    .await;

    assert_eq!(
        f.ok(
            &desktop("alfonso-desktop"),
            "consent.answer",
            answer(&declined, "decline")
        )
        .await["ok"],
        true
    );
    let at = expected("tombstone")["settled_at"].as_i64().unwrap();
    f.clock.set(at - LIFETIME);
    statement["grants"][0]["selector"] = json!("apikey:retired-test");
    statement["issued_at_ms"] = json!(at - LIFETIME);
    statement["expires_at_ms"] = json!(at);
    let expired = f.request(&owner, filing(&encode(&statement))).await;
    // Recorded at its deadline, so that its content is gone a day after that.
    f.clock.set(at);
    f.ok(&phone, "consent.list_pending", json!({})).await;
    f.clock.set(NOW + 60_000);

    let first = replay(&f, &owner, outgoing, "consent_answers_first_poll").await;
    assert_eq!(first["cursor"], expected("answers_partial_page")["cursor"]);
    assert_eq!(first["continuation"], first["cursor"]);
    let allow = &first["records"][0];
    // The vault can find the allow record by digest without learning the card id.
    let bytes = URL_SAFE_NO_PAD
        .decode(allow["vault_access"]["statement_b64url"].as_str().unwrap())
        .unwrap();
    assert_eq!(
        format!("{:x}", Sha256::digest(bytes)),
        sample["statement_sha256"].as_str().unwrap()
    );
    matches_fixture(allow, expected("allow_record"), id);

    let last = replay(&f, &owner, outgoing, "consent_answers_continuation").await;
    assert_eq!(last["cursor"], expected("answers_final_page")["cursor"]);
    assert!(last.get("continuation").is_none());
    matches_fixture(&last["records"][1], expected("decline_record"), &declined);
    let mut tombstone = expected("tombstone").clone();
    tombstone["elicitation_id"] = json!(expired);
    assert_eq!(last["records"][2], tombstone);
    assert_eq!(
        f.ok(&filer("aft"), "consent.answers", json!({"since":0}))
            .await["records"],
        json!([])
    );
    assert_eq!(
        f.ok(&filer("prefrontal"), "consent.outcomes", json!({"since":0}))
            .await["records"],
        json!([])
    );

    for name in ["consent_ack_1", "consent_ack_2"] {
        assert_eq!(
            &replay(&f, &owner, outgoing, name).await,
            expected("ack_result")
        );
    }
    assert_eq!(
        f.ok(&owner, "consent.answers", json!({"since":0})).await,
        json!({"records":[],"cursor":7})
    );

    // Replace the id the mock Cingulate returned with the id this store minted.
    let mut params = withdraw["params"].clone();
    assert_eq!(
        params["elicitation_id"],
        expected("withdraw_result")["elicitation_id"]
    );
    params["elicitation_id"] = json!(withdrawn);
    let result = f
        .ok(&owner, withdraw["method"].as_str().unwrap(), params)
        .await;
    matches_fixture(&result, expected("withdraw_result"), &withdrawn);
}

#[tokio::test]
async fn vault_access_refuses_each_invalid_filing_rule() {
    let cases = vectors("cases.json");
    let sample = |name| named(&cases["statements"], name);
    let grant: Value = serde_json::from_str(
        sample("grant_with_computer")["statement_utf8"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let enroll: Value = serde_json::from_str(
        sample("enroll_four_grants")["statement_utf8"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let valid = filing(&encode(&grant));
    let f = Fixture::open(None).await;
    f.clock.set(NOW);
    let owner = filer("claustrum");
    for unauthorized in [
        filer("aft"),
        filer("cerebellum"),
        desktop("alfonso-desktop"),
    ] {
        assert_eq!(
            f.call(&unauthorized, "consent.request", valid.clone())
                .await
                .unwrap_err()["code"],
            "elicitation_requester_refused"
        );
    }
    let before = f.rows();
    let mut invalid = vec![
        ("missing body", json!({"kind":"vault_access"})),
        (
            "non-object body",
            json!({"kind":"vault_access","vault_access":null}),
        ),
        (
            "missing statement",
            json!({"kind":"vault_access","vault_access":{}}),
        ),
        ("non-string statement", filing(&json!(null))),
        ("non-base64url", filing(&json!("@@@"))),
        (
            "padded base64",
            filing(&json!(format!(
                "{}=",
                sample("grant_with_computer")["statement_b64url"]
                    .as_str()
                    .unwrap()
            ))),
        ),
        (
            "non-JSON",
            filing(&json!(URL_SAFE_NO_PAD.encode(b"not JSON"))),
        ),
        (
            "non-canonical JSON",
            filing(&json!(URL_SAFE_NO_PAD.encode(format!(
                " {}",
                sample("grant_with_computer")["statement_utf8"]
                    .as_str()
                    .unwrap()
            )))),
        ),
        (
            "unknown selector from vault decoder-only corpus",
            filing(&vectors("decoder-only.json")["statement_b64url"]),
        ),
    ];
    for (field, value) in [
        ("title", json!("Spoofed")),
        ("requester", json!("reserved:claustrum")),
        ("dedup_key", json!("custom")),
    ] {
        let mut extra = valid.clone();
        extra[field] = value;
        invalid.push((field, extra));
    }
    let mut extra = valid.clone();
    extra["vault_access"]["source"] = json!("unexpected");
    invalid.push(("unexpected nested filing field", extra));

    for (field, value) in [
        ("kind", json!("other")),
        ("v", json!("ck-vault-access-statement/v2")),
        ("request_id", json!("A".repeat(64))),
        ("request_id", json!("1".repeat(63))),
        ("op_sha256", json!("z".repeat(64))),
        (
            "computer",
            json!("fed-phone:11111111111111111111111111111111"),
        ),
        ("computer", json!("fed-computer:ABC")),
        ("computer", Value::Null),
        ("principal", json!("reserved:")),
        ("principal", json!("reserved:module|other")),
        ("principal", json!("enrolled:A")),
        ("principal", json!("enrolled:a")),
        ("principal", json!(format!("enrolled:{}", "a".repeat(33)))),
        ("principal", json!("direct:person")),
        ("issued_at_ms", json!(-1)),
        ("issued_at_ms", json!(NOW as f64 + 0.5)),
        ("expires_at_ms", json!(NOW + LIFETIME + 1)),
        ("expires_at_ms", json!(9_007_199_254_740_992_u64)),
        ("grants", json!([])),
        ("grants", json!([grant["grants"][0], grant["grants"][0]])),
        ("proposed_name", json!("plugin")),
        ("final_name", json!("plugin")),
        ("display_name", json!("Plugin")),
        ("display_name", Value::Null),
        ("grant_requested", json!(true)),
    ] {
        let mut changed = grant.clone();
        changed[field] = value;
        invalid.push((field, filing(&encode(&changed))));
    }
    for (pointer, value) in [
        ("/grants/0/operation", json!("sign")),
        ("/grants/0/selector", json!("")),
        ("/grants/0/selector_kind", json!("category")), // `apikey:openai` isn't a category name.
        (
            "/grants/0",
            json!({"selector_kind":"exact","selector":"x","operation":"read","unknown":true}),
        ),
    ] {
        let mut changed = grant.clone();
        *changed.pointer_mut(pointer).unwrap() = value;
        invalid.push((pointer, filing(&encode(&changed))));
    }
    for (field, value) in [
        ("final_name", json!("other-plugin")),
        ("final_name", Value::Null),
        ("proposed_name", json!("a_under")),
        ("principal", json!("reserved:module")),
        ("display_name", json!("")),
        ("display_name", json!("é".repeat(41))),
        ("display_name", json!("Plugin\u{7f}")),
        ("display_name", json!("Plugin\u{2028}")),
        ("display_name", json!("Plugin\u{2029}")),
        ("display_name", json!("Plugin\u{202e}")),
        ("display_name", json!("Plugin\u{200b}")),
        ("display_name", json!(" Plugin ")),
    ] {
        let mut changed = enroll.clone();
        changed[field] = value;
        invalid.push((field, filing(&encode(&changed))));
    }
    let mut five = enroll.clone();
    five["grants"]
        .as_array_mut()
        .unwrap()
        .push(grant["grants"][0].clone());
    invalid.push(("five enrollment grants", filing(&encode(&five))));
    for field in [
        "request_id",
        "op_sha256",
        "grants",
        "v",
        "kind",
        "principal",
        "issued_at_ms",
        "expires_at_ms",
        "proposed_name",
        "final_name",
    ] {
        let mut missing = enroll.clone();
        missing.as_object_mut().unwrap().remove(field);
        invalid.push((field, filing(&encode(&missing))));
    }
    for (rule, params) in invalid {
        let error = f.call(&owner, "consent.request", params).await.unwrap_err();
        assert_eq!(
            error["code"], "elicitation_invalid_request",
            "{rule}: {error}"
        );
    }
    assert_eq!(f.rows(), before, "refusals must not file cards");

    // Only the vault knows which program may read an id that it reserves, and it
    // refuses the others before it files a card.
    for selector in [
        "signing:bus-leaf:42",
        "signing:fleet-record:42",
        "kem:vault-transfer:42",
        "kem:secret-deposit:test",
        "opaque:github-app-webhook:test",
    ] {
        let mut reserved = grant.clone();
        reserved["grants"][0]["selector"] = json!(selector);
        f.request(&owner, filing(&encode(&reserved))).await;
    }

    let id = f.request(&owner, valid.clone()).await;
    f.clock.set(NOW + LIFETIME - 1);
    assert_eq!(f.request(&owner, valid.clone()).await, id);
    f.clock.set(NOW + LIFETIME);
    assert_eq!(
        f.call(&owner, "consent.request", valid).await.unwrap_err()["code"],
        "elicitation_expired"
    );
    assert_eq!(
        f.call(
            &phone(&cases, Some("production")),
            "consent.answer",
            answer(&id, "allow")
        )
        .await
        .unwrap_err()["code"],
        "elicitation_expired"
    );
    let expired = f.ok(&owner, "consent.answers", json!({"since":0})).await;
    assert_eq!(expired["records"][0]["state"], "expired");
    assert!(expired["records"][0].get("answered_choice_id").is_none());
}

async fn capture(
    files: &mut BTreeMap<String, Vec<u8>>,
    name: &str,
    f: &Fixture,
    stamp: &Stamp,
    method: &str,
    params: Value,
) -> Value {
    let request = serde_json::to_vec(&json!({"method":method,"params":params})).unwrap();
    let bytes = match f.handler.handle_stamped(stamp, &request).await {
        HandlerOutcome::Response(bytes) => bytes,
        // Keep only the code and message in these samples; the frame can also have a detail.
        HandlerOutcome::Error { code, message }
        | HandlerOutcome::ErrorWithDetail { code, message, .. } => {
            serde_json::to_vec(&json!({"code":code,"message":message})).unwrap()
        }
        other => panic!("{method}: {other:?}"),
    };
    let value = serde_json::from_slice(&bytes).unwrap();
    assert!(files
        .insert(format!("{name}-request.json"), request)
        .is_none());
    assert!(files.insert(format!("{name}-reply.json"), bytes).is_none());
    value
}

#[tokio::test]
async fn vault_access_served_cards_regenerate_byte_for_byte() {
    let cases = vectors("cases.json");
    let production_phone = phone(&cases, Some("production"));
    let verified_desktop = desktop("alfonso-desktop");
    let owner = filer("claustrum");
    let f = Fixture::open(None).await;
    f.clock.set(NOW);
    f.pin_store_instance(INSTANCE);
    let features = json!({"clientFeatures":[FEATURE]});
    let mut watch = Watch::open(&f.handler, &verified_desktop, features.clone());
    let mut legacy = Watch::open(&f.handler, &verified_desktop, json!({}));
    assert_eq!(watch.next_value().await, json!({"type":"reread"}));
    assert_eq!(legacy.next_value().await, json!({"type":"reread"}));

    let mut files = BTreeMap::new();
    let mut ids = BTreeMap::new();
    for statement in cases["statements"].as_array().unwrap() {
        let name = statement["name"].as_str().unwrap().replace('_', "-");
        let reply = capture(
            &mut files,
            &format!("{name}-filing"),
            &f,
            &owner,
            "consent.request",
            filing(&statement["statement_b64url"]),
        )
        .await;
        let id = reply["result"]["elicitation_id"].as_str().unwrap();
        ids.insert(name.clone(), id.to_owned());
        let mut get = features.clone();
        get["elicitationId"] = json!(id);
        let stamp = if name.starts_with("enroll") {
            &verified_desktop
        } else {
            &production_phone
        };
        let reply = capture(
            &mut files,
            &format!("{name}-get"),
            &f,
            stamp,
            "consent.get",
            get,
        )
        .await;
        let card = &reply["result"];
        assert_eq!(
            card["vaultAccess"]["statement_b64url"],
            statement["statement_b64url"]
        );
        assert_eq!(card["kind"], "vault_access");
        assert_eq!(card["title"], "Vault access approval");
        assert_eq!(card["prompt"], "Review the vault's requested access.");
        assert_eq!(card["requesterLabel"], "reserved:claustrum");
        assert_eq!(card["default"], "decline");
        assert_eq!(card["expiresAtMs"], NOW + LIFETIME);
        let push = watch.next().await;
        let item: Value = serde_json::from_slice(&push).unwrap();
        assert_eq!(item["type"], "changed");
        assert_eq!(item["card"], *card);
        if name == "enroll-four-grants" {
            files.insert("enroll-four-grants-watch-created.json".into(), push);
        }
    }
    assert_eq!(ids.len(), 5);
    let list = capture(
        &mut files,
        "phone-list",
        &f,
        &production_phone,
        "consent.list_pending",
        features.clone(),
    )
    .await;
    let desktop_list = capture(
        &mut files,
        "desktop-list",
        &f,
        &verified_desktop,
        "consent.list_pending",
        features.clone(),
    )
    .await;
    assert_eq!(list, desktop_list);
    assert_eq!(
        list["result"]["records"].as_array().unwrap().len(),
        ids.len()
    );
    let legacy_list = f
        .ok(
            &verified_desktop,
            "consent.list_pending",
            json!({"if_revision":list["result"]["revision"]}),
        )
        .await;
    assert_eq!(legacy_list["records"], json!([]));

    let id = &ids["grant-with-computer"];
    let simulator = bind(
        "fed-sim:11111111111111111111111111111111",
        principal("callosum"),
        RouteBindPeer::new(),
    );
    let plain = Stamp::from_principal(Some(&Principal::Direct));
    let development_phone = phone(&cases, Some("development"));
    let unverified_phone = phone(&cases, None);
    let other_app = desktop("another-app");
    for (name, stamp, code) in [
        ("plain-local", &plain, "elicitation_operator_required"),
        ("simulator", &simulator, "elicitation_operator_required"),
        (
            "development-phone",
            &development_phone,
            "elicitation_vault_access_approval_required",
        ),
        (
            "unverified-phone",
            &unverified_phone,
            "elicitation_vault_access_approval_required",
        ),
        (
            "other-app",
            &other_app,
            "elicitation_vault_access_approval_required",
        ),
    ] {
        let reply = capture(
            &mut files,
            &format!("answer-refused-{name}"),
            &f,
            stamp,
            "consent.answer",
            answer(id, "allow"),
        )
        .await;
        assert_eq!(reply["code"], code);
        assert_eq!(
            f.call(stamp, "consent.answer", answer(id, "decline"))
                .await
                .unwrap_err()["code"],
            code
        );
    }
    let actual_local = bind("local-program", Principal::Direct, RouteBindPeer::new());
    assert!(f
        .call(&actual_local, "consent.answer", answer(id, "allow"))
        .await
        .is_err());
    for field in [
        "envelope_b64url",
        "signature_b64url",
        "signature",
        "inputs",
        "card_ref",
        "operator_app",
    ] {
        let mut params = answer(id, "allow");
        params[field] = Value::Null;
        assert_eq!(
            f.call(&production_phone, "consent.answer", params)
                .await
                .unwrap_err()["code"],
            "invalid_params"
        );
    }
    assert_eq!(
        f.call(&production_phone, "consent.answer", answer(id, "always"))
            .await
            .unwrap_err()["code"],
        "elicitation_invalid_choice"
    );
    assert_eq!(
        f.call(
            &verified_desktop,
            "consent.answer",
            json!({"elicitationId":id,"choiceId":"allow"})
        )
        .await
        .unwrap_err()["code"],
        "elicitation_vault_access_approval_required"
    );
    assert_eq!(
        f.call(
            &verified_desktop,
            "consent.get",
            json!({"elicitationId":id})
        )
        .await
        .unwrap_err()["code"],
        "elicitation_not_found"
    );

    for (name, stamp, card, choice) in [
        ("answer-phone-allow", &production_phone, id, "allow"),
        (
            "answer-desktop-allow",
            &verified_desktop,
            &ids["enroll-four-grants"],
            "allow",
        ),
        (
            "answer-desktop-decline",
            &verified_desktop,
            &ids["enroll-zero-grants"],
            "decline",
        ),
    ] {
        let reply = capture(
            &mut files,
            name,
            &f,
            stamp,
            "consent.answer",
            answer(card, choice),
        )
        .await;
        assert_eq!(reply["result"]["ok"], true);
        assert_eq!(reply["result"]["elicitation"]["answeredChoiceId"], choice);
        let changed = watch.next_value().await;
        assert_eq!(changed["type"], "changed");
        assert_eq!(changed["card"]["elicitationId"], *card);
        assert_eq!(changed["card"]["state"], "answered");
    }
    f.clock.set(NOW + LIFETIME + cingulate_store::RETENTION_MS);
    f.ok(&owner, "consent.answers", json!({"since":0})).await;
    let removed = watch.next_value().await;
    assert_eq!(removed["type"], "removed");
    legacy.quiet().await;
    for w in [watch, legacy] {
        w.unsubscribe();
        assert!(matches!(w.outcome().await, HandlerOutcome::Streamed));
    }

    let root = corpus(SERVED);
    // Keep the published samples for the removed route without replaying it.
    for (name, pin) in [
        (
            "answer-refused-dev-local-operator-reply.json",
            "68311b76d80069b03750118277bd8d1e2153e8a51c25b9529da330c09c0084c7",
        ),
        (
            "answer-refused-dev-local-operator-request.json",
            "5d3387e483a353a7bf2c91fa12847636efecd3dc66dbf2f2ed1a24d85e01b578",
        ),
    ] {
        let archived = fs::read(root.join(name)).unwrap();
        assert_eq!(format!("{:x}", Sha256::digest(&archived)), pin, "{name}");
        files.insert(name.into(), archived);
    }
    files.insert(
        "README.md".into(),
        fs::read(root.join("README.md")).unwrap(),
    );
    let sums = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect::<String>();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    if std::env::var_os("CK_EMIT_VAULT_ACCESS_VECTORS").is_some() {
        for (name, bytes) in &files {
            if name != "README.md" {
                fs::write(root.join(name), bytes).unwrap();
            }
        }
    }
    let actual = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(actual, files.keys().cloned().collect());
    for (name, bytes) in files {
        assert_eq!(fs::read(root.join(&name)).unwrap(), bytes, "{name}");
    }
}
