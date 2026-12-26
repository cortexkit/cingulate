use crate::served;
use crate::support;
use crate::watch_pending;

use std::{
    collections::BTreeSet,
    fs,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use async_trait::async_trait;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_decode::ConsentRequest;
use ck_cingulate::{PermissionsCallError, PermissionsCatalog, PermissionsRuntime, Stamp};
use serde_json::{json, Value};
use subc_client_rs::{HandlerOutcome, RouteBindRequest, RouteHandle};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    BindIdentity, Principal, RouteTarget,
};
use support::{corpus, stamp, vector, worker::principal, Fixture};
use watch_pending::Watch;

const CORPUS: &str = "vault-recovery-passkey-synthetic-v1";
const FEATURE: &str = "vault-recovery-passkey";
const SERVED: &str = "vault-recovery-passkey-served-v1.1";
const FILING_INPUT: &str = "card.filing.json";
const FILED_AT: i64 = 1_800_000_000_000;

fn encode(statement: &Value) -> String {
    URL_SAFE_NO_PAD.encode(serde_jcs::to_vec(statement).unwrap())
}

fn filing(statement_b64url: &str) -> Value {
    json!({"kind":"vault_recovery_passkey", "vault_recovery_passkey":{"statement_b64url":statement_b64url}})
}

fn answer(id: &str, choice: &str) -> Value {
    json!({"elicitationId":id, "choiceId":choice, "clientFeatures":[FEATURE]})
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

fn phone(build: Option<&str>) -> Stamp {
    bind(
        "fed-phone:11111111111111111111111111111111",
        principal("callosum"),
        RouteBindPeer::new().with_peer_build(build.map(str::to_owned)),
    )
}

fn desktop() -> Stamp {
    bind(
        "desktop",
        Principal::Direct,
        RouteBindPeer::new().with_operator_app(Some(OperatorApp::new("alfonso-desktop", 5))),
    )
}

fn assert_refusal(name: &str, filing: Value, field: &str) {
    let refusal = ConsentRequest::decode(filing).expect_err(name);
    assert_eq!(refusal.code, "elicitation_invalid_request", "{name}");
    assert_eq!(
        refusal.message,
        format!("invalid vault_recovery_passkey {field}"),
        "{name}"
    );
}

#[test]
fn vault_recovery_passkey_decodes_synthetic_statement_and_refuses_each_vector() {
    let cases = vector(CORPUS, "cases.json");
    let statement = &cases["statement"];
    let request = ConsentRequest::decode(filing(&encode(statement))).unwrap();
    assert_eq!(
        request
            .vault_recovery_passkey
            .unwrap()
            .deadline_and_digest()
            .unwrap(),
        (
            4_000_000_600_000,
            cases["sha256"].as_str().unwrap().to_owned()
        )
    );

    for case in cases["refusals"].as_array().unwrap() {
        let mut changed = statement.clone();
        changed
            .as_object_mut()
            .unwrap()
            .extend(case["set"].as_object().unwrap().clone());
        assert_refusal(
            case["name"].as_str().unwrap(),
            filing(&encode(&changed)),
            case["field"].as_str().unwrap(),
        );
    }
}

#[test]
fn vault_recovery_passkey_requires_closed_filing_and_canonical_statement() {
    let cases = vector(CORPUS, "cases.json");
    let statement = &cases["statement"];
    for field in statement.as_object().unwrap().keys() {
        let mut missing = statement.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert_refusal(field, filing(&encode(&missing)), "statement_b64url");
    }

    let canonical = encode(statement);
    assert_refusal(
        "padding",
        filing(&format!("{canonical}=")),
        "statement_b64url",
    );
    let pretty = URL_SAFE_NO_PAD.encode(serde_json::to_vec_pretty(statement).unwrap());
    assert_refusal("whitespace", filing(&pretty), "statement_b64url");
    let members: Vec<_> = statement
        .as_object()
        .unwrap()
        .iter()
        .rev()
        .map(|(key, value)| format!("{}:{value}", json!(key)))
        .collect();
    let unsorted = URL_SAFE_NO_PAD.encode(format!("{{{}}}", members.join(",")));
    assert_refusal("unsorted keys", filing(&unsorted), "statement_b64url");

    let mut padded_key = statement.clone();
    padded_key["kem_public_b64url"] = json!(format!(
        "{}=",
        statement["kem_public_b64url"].as_str().unwrap()
    ));
    assert_refusal(
        "padded public key",
        filing(&encode(&padded_key)),
        "kem_public_b64url",
    );

    let mut extra = filing(&canonical);
    extra["title"] = json!("Spoofed title");
    assert_refusal("extra filing member", extra, "filing fields");
    for field in ["expires_in_ms", "expires_at_ms"] {
        let mut extra = filing(&canonical);
        extra[field] = json!(30_000);
        assert_refusal(field, extra, "filing fields");
    }
    let mut extra = filing(&canonical);
    extra["vault_recovery_passkey"]["source"] = json!("unexpected");
    assert_refusal("extra nested filing member", extra, "filing fields");
}

/// Connected Devices, once it answers.
struct Computers {
    fingerprint: String,
    ready: AtomicBool,
}

#[async_trait]
impl PermissionsRuntime for Computers {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        panic!("a card's names never need the catalog")
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        _: Value,
    ) -> Result<Value, PermissionsCallError> {
        assert_eq!((module, method), ("callosum", "callosum.computers_read"));
        if !self.ready.load(Ordering::Relaxed) {
            return Err(PermissionsCallError::Refused("starting".into()));
        }
        Ok(json!({
            "self":{"machine_id":"studio-id", "fingerprint":self.fingerprint, "name":"Studio"},
            "computers":[]
        }))
    }
}

#[tokio::test]
async fn the_card_names_the_computer_as_soon_as_its_name_is_known() {
    let statement = vector(CORPUS, "cases.json")["statement"].clone();
    let f = Fixture::open(None).await;
    f.clock.set(statement["issued_at_ms"].as_i64().unwrap());
    let computers = Arc::new(Computers {
        fingerprint: statement["computer"].as_str().unwrap()["fed-computer:".len()..].into(),
        ready: AtomicBool::new(false),
    });
    f.handler.set_permissions_runtime(computers.clone());
    let owner = bind("claustrum", principal("claustrum"), RouteBindPeer::new());
    let id = f.request(&owner, filing(&encode(&statement))).await;
    let get = json!({"elicitationId":id, "clientFeatures":[FEATURE]});
    let sentence = |computer: &str| {
        format!("For {computer}. Your device makes a passkey file that can restore this computer's vault.")
    };

    for reader in [phone(Some("production")), desktop()] {
        computers.ready.store(false, Ordering::Relaxed);
        let list = json!({"clientFeatures":[FEATURE]});
        let unnamed = f.ok(&reader, "consent.list_pending", list).await;
        assert_eq!(
            unnamed["records"][0]["prompt"],
            sentence("computer 0123abcd")
        );
        let poll = |revision: &Value| json!({"clientFeatures":[FEATURE], "if_revision":revision});
        let same = f
            .ok(&reader, "consent.list_pending", poll(&unnamed["revision"]))
            .await;
        assert_eq!(same["unchanged"], true);

        computers.ready.store(true, Ordering::Relaxed);
        let named = f
            .ok(&reader, "consent.list_pending", poll(&unnamed["revision"]))
            .await;
        assert_eq!(named["records"][0]["prompt"], sentence("Studio"));
        let same = f
            .ok(&reader, "consent.list_pending", poll(&named["revision"]))
            .await;
        assert_eq!(same["unchanged"], true);
        let card = f.ok(&reader, "consent.get", get.clone()).await;
        assert_eq!(card, named["records"][0]);
    }
    let mut decline = get;
    decline["choiceId"] = json!("decline");
    let reply = f.ok(&desktop(), "consent.answer", decline).await;
    assert_eq!(reply["elicitation"]["prompt"], sentence("Studio"));
}

/// A person can go back to an older version while such a card is open.
#[tokio::test]
async fn a_recovery_card_from_a_newer_version_hides_no_other_card() {
    let statement = vector(CORPUS, "cases.json")["statement"].clone();
    let f = Fixture::open(None).await;
    f.clock.set(statement["issued_at_ms"].as_i64().unwrap());
    let owner = bind("claustrum", principal("claustrum"), RouteBindPeer::new());
    f.request(&owner, filing(&encode(&statement))).await;
    f.sql()
        .execute(
            "UPDATE elicitation_records SET record_json=json_set(record_json,'$.request.newer_member',1)",
            [],
        )
        .unwrap();
    let known = f.request(&stamp("direct"), support::app_body()).await;
    let list = json!({"clientFeatures":[FEATURE]});
    let list = f
        .ok(&phone(Some("production")), "consent.list_pending", list)
        .await;
    let shown = list["records"].as_array().unwrap();
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0]["elicitationId"], known);
}

#[tokio::test]
async fn vault_recovery_passkey_serves_production_phones_and_trusted_desktop_with_renderer() {
    let f = Fixture::open(None).await;
    let cases = vector(CORPUS, "cases.json");
    let statement = &cases["statement"];
    let encoded = encode(statement);
    let now = statement["issued_at_ms"].as_i64().unwrap();
    let expiry = statement["expires_at_ms"].as_i64().unwrap();
    f.clock.set(now);
    let owner = bind("claustrum", principal("claustrum"), RouteBindPeer::new());
    let phone = phone(Some("production"));
    let desktop = desktop();
    let features = json!({"clientFeatures":[FEATURE]});

    for outsider in [&desktop, &phone, &stamp("reserved:cerebellum")] {
        assert_eq!(
            f.call(outsider, "consent.request", filing(&encoded))
                .await
                .unwrap_err()["code"],
            "elicitation_requester_refused"
        );
    }
    let mut watch = Watch::open(&f.handler, &phone, features.clone());
    let mut desktop_watch = Watch::open(&f.handler, &desktop, features.clone());
    let mut hidden = Watch::open(&f.handler, &desktop, json!({}));
    assert_eq!(watch.next_value().await, json!({"type":"reread"}));
    assert_eq!(desktop_watch.next_value().await, json!({"type":"reread"}));
    assert_eq!(hidden.next_value().await, json!({"type":"reread"}));

    let id = f.request(&owner, filing(&encoded)).await;
    f.clock.set(now + 1);
    assert_eq!(f.request(&owner, filing(&encoded)).await, id);
    let get = json!({"elicitationId":id, "clientFeatures":[FEATURE]});
    let card = f.ok(&phone, "consent.get", get.clone()).await;
    assert_eq!(card["kind"], "vault_recovery_passkey");
    assert_eq!(
        card["vaultRecoveryPasskey"],
        json!({"statement_b64url":encoded})
    );
    assert_eq!(card["requesterLabel"], "reserved:claustrum");
    assert_eq!(card["subject"]["label"], "reserved:claustrum");
    assert_eq!(card["title"], "Make a recovery passkey file");
    assert_eq!(card["prompt"], "For computer 0123abcd. Your device makes a passkey file that can restore this computer's vault.");
    assert_eq!(card["default"], "decline");
    assert_eq!(card["onExpiry"], "deny");
    assert_eq!(card["urgency"], "normal");
    assert_eq!(card["materialDamage"], false);
    assert_eq!(card["expiresAtMs"], expiry);
    assert_eq!(
        card["target"],
        json!({"kind":"vault_recovery_passkey","label":"Recovery passkey"})
    );
    assert_eq!(
        card["options"],
        json!([
            {"id":"allow","label":"Allow","effect":"grant"},
            {"id":"decline","label":"Decline","effect":"decline"}
        ])
    );
    let changed = watch.next_value().await;
    assert_eq!(changed["type"], "changed");
    assert_eq!(changed["card"], card);
    let list = f.ok(&phone, "consent.list_pending", features.clone()).await;
    assert_eq!(list["records"], json!([card]));

    let desktop_card = f.ok(&desktop, "consent.get", get.clone()).await;
    assert_eq!(desktop_card, card);
    let desktop_list = f
        .ok(&desktop, "consent.list_pending", features.clone())
        .await;
    assert_eq!(desktop_list["records"], json!([card]));
    let desktop_changed = desktop_watch.next_value().await;
    assert_eq!(desktop_changed["type"], "changed");
    assert_eq!(desktop_changed["card"], card);

    for (reader, features) in [
        (&desktop, json!({})),
        (&self::phone(Some("development")), features.clone()),
        (&self::phone(None), features.clone()),
        (&phone, json!({"clientFeatures":["vault-access-approval"]})),
    ] {
        let mut list_params = features.clone();
        list_params["if_revision"] = list["revision"].clone();
        assert_eq!(
            f.ok(reader, "consent.list_pending", list_params).await["records"],
            json!([])
        );
        let mut get = features.clone();
        get["elicitationId"] = json!(id);
        assert_eq!(
            f.call(reader, "consent.get", get.clone())
                .await
                .unwrap_err()["code"],
            "elicitation_not_found"
        );
        for choice in ["allow", "decline"] {
            get["choiceId"] = json!(choice);
            assert_eq!(
                f.call(reader, "consent.answer", get.clone())
                    .await
                    .unwrap_err()["code"],
                "elicitation_vault_recovery_passkey_required"
            );
        }
    }

    f.clock.set(expiry);
    assert_eq!(
        f.call(&phone, "consent.answer", answer(&id, "allow"))
            .await
            .unwrap_err()["code"],
        "elicitation_expired"
    );
    let answers = f.ok(&owner, "consent.answers", json!({"since":0})).await;
    assert_eq!(answers["records"][0]["state"], "expired");
    assert_eq!(
        answers["records"][0]["vault_recovery_passkey"]["statement_b64url"],
        encoded
    );
    let expired = watch.next_value().await;
    assert_eq!(expired["type"], "changed");
    assert_eq!(expired["card"]["state"], "expired");

    f.clock.set(expiry + cingulate_store::RETENTION_MS);
    let answers = f.ok(&owner, "consent.answers", json!({"since":0})).await;
    assert_eq!(
        answers["records"],
        json!([{"elicitation_id":id,"state":"expired","settled_at":expiry}])
    );
    let removed = watch.next_value().await;
    assert_eq!(removed["type"], "removed");
    assert_eq!(removed["elicitation_id"], id);
    hidden.quiet().await;
    for w in [watch, desktop_watch, hidden] {
        w.unsubscribe();
        assert!(matches!(w.outcome().await, HandlerOutcome::Streamed));
    }
}

#[tokio::test]
async fn vault_recovery_passkey_trusted_local_desktop_answers_choice_only() {
    let cases = vector(CORPUS, "cases.json");
    let statement = &cases["statement"];
    let owner = bind("claustrum", principal("claustrum"), RouteBindPeer::new());
    let desktop = desktop();

    for choice in ["allow", "decline"] {
        let f = Fixture::open(None).await;
        f.clock.set(statement["issued_at_ms"].as_i64().unwrap());
        let id = f.request(&owner, filing(&encode(statement))).await;
        let mut with_envelope = answer(&id, choice);
        with_envelope["envelope_b64url"] = json!("not-a-recovery-file");
        assert_eq!(
            f.call(&desktop, "consent.answer", with_envelope)
                .await
                .unwrap_err()["code"],
            "invalid_params"
        );

        let result = f.ok(&desktop, "consent.answer", answer(&id, choice)).await;
        assert_eq!(result["ok"], true, "{choice}");
        assert_eq!(result["elicitation"]["answeredChoiceId"], choice);
        assert_eq!(result["elicitation"]["answeredSurface"], "operator_app");
        assert!(result["elicitation"].get("answeredDevice").is_none());
        let stored = f.stored_record(&id);
        assert!(stored.secret_use_answer.is_none());
    }
}

#[tokio::test]
async fn vault_recovery_passkey_records_choice_without_applying_recovery() {
    let f = Fixture::open(None).await;
    let cases = vector(CORPUS, "cases.json");
    let mut statement = cases["statement"].clone();
    f.clock.set(statement["issued_at_ms"].as_i64().unwrap());
    let owner = bind("claustrum", principal("claustrum"), RouteBindPeer::new());
    let phone = phone(Some("production"));

    let declined_statement = encode(&statement);
    let declined = f.request(&owner, filing(&declined_statement)).await;
    let result = f
        .ok(&phone, "consent.answer", answer(&declined, "decline"))
        .await;
    assert_eq!(result["ok"], true);
    assert_eq!(result["elicitation"]["answeredChoiceId"], "decline");

    statement["request_id"] = json!("cccccccccccccccccccccccccccccccc");
    let mut body = filing(&encode(&statement));
    body["require_presence"] = json!(true);
    let allowed = f.request(&owner, body).await;
    let mut choice = answer(&allowed, "allow");
    let refused = f.ok(&phone, "consent.answer", choice.clone()).await;
    assert_eq!(refused["code"], "elicitation_presence_required");
    choice["userPresence"] = json!("verified");
    let mut envelope = choice.clone();
    envelope["envelope_b64url"] = json!("not-a-recovery-file");
    assert_eq!(
        f.call(&phone, "consent.answer", envelope)
            .await
            .unwrap_err()["code"],
        "invalid_params"
    );
    let result = f.ok(&phone, "consent.answer", choice).await;
    assert_eq!(result["ok"], true);
    assert_eq!(result["elicitation"]["answeredChoiceId"], "allow");

    let answers = f.ok(&owner, "consent.answers", json!({"since":0})).await;
    let declined_record = &answers["records"][0];
    assert_eq!(declined_record["elicitation_id"], declined);
    assert_eq!(declined_record["state"], "answered");
    assert_eq!(declined_record["answered_choice_id"], "decline");
    assert_eq!(
        declined_record["vault_recovery_passkey"]["statement_b64url"],
        declined_statement
    );
    assert_eq!(answers["records"][1]["answered_choice_id"], "allow");
    assert_eq!(
        f.ok(
            &stamp("reserved:prefrontal"),
            "consent.outcomes",
            json!({"since":0})
        )
        .await["records"],
        json!([])
    );
}

#[tokio::test]
async fn vault_recovery_passkey_production_phone_answers_with_full_features() {
    // The filing reuses the served vectors' checked-in vault sample. The
    // answering stamp is a paired phone on a production build, which is the
    // only route that can list, read and answer a vault recovery card.
    const FULL_FEATURES: [&str; 7] = [
        "option-group",
        "secret-use-approval",
        "config-plan",
        "sandbox-escape-approval",
        "sandbox-escape-always",
        "vault-access-approval",
        "vault-recovery-passkey",
    ];
    fn full_features() -> Value {
        json!(FULL_FEATURES)
    }
    // The phone's answer carries only an id, a choice and the feature list.
    fn full_answer(id: &str, choice: &str) -> Value {
        json!({
            "elicitationId": id,
            "choiceId": choice,
            "clientFeatures": full_features(),
        })
    }

    let filing: Value =
        serde_json::from_slice(&fs::read(corpus(SERVED).join(FILING_INPUT)).unwrap()).unwrap();

    for choice in ["allow", "decline"] {
        let f = Fixture::open(None).await;
        f.clock.set(FILED_AT);
        let owner = bind("claustrum", principal("claustrum"), RouteBindPeer::new());
        let phone = phone(Some("production"));
        let id = f.request(&owner, filing.clone()).await;

        let list_params = json!({"clientFeatures": full_features()});
        let get_params = json!({"elicitationId": id, "clientFeatures": full_features()});
        let card = f.ok(&phone, "consent.get", get_params).await;
        assert_eq!(card["state"], "pending", "{choice}");
        assert_eq!(card["kind"], "vault_recovery_passkey", "{choice}");
        let list = f.ok(&phone, "consent.list_pending", list_params).await;
        assert_eq!(list["records"], json!([card]), "{choice}");

        let result = f
            .ok(&phone, "consent.answer", full_answer(&id, choice))
            .await;
        assert_eq!(result["ok"], true, "{choice}");
        assert_eq!(result["elicitation"]["state"], "answered", "{choice}");
        assert_eq!(
            result["elicitation"]["answeredChoiceId"], choice,
            "{choice}"
        );
    }

    // An extra member outside the id, choice and feature list is refused and
    // the card stays pending.
    let f = Fixture::open(None).await;
    f.clock.set(FILED_AT);
    let owner = bind("claustrum", principal("claustrum"), RouteBindPeer::new());
    let phone = phone(Some("production"));
    let id = f.request(&owner, filing.clone()).await;
    let mut bad = full_answer(&id, "decline");
    bad["harness"] = json!("x");
    assert_eq!(
        f.call(&phone, "consent.answer", bad).await.unwrap_err()["code"],
        "invalid_params"
    );
    let card = f
        .ok(
            &phone,
            "consent.get",
            json!({"elicitationId": id, "clientFeatures": full_features()}),
        )
        .await;
    assert_eq!(card["state"], "pending");
    assert!(card.get("answeredChoiceId").is_none());
    let list = f
        .ok(
            &phone,
            "consent.list_pending",
            json!({"clientFeatures": full_features()}),
        )
        .await;
    assert_eq!(list["records"], json!([card]));
}

#[tokio::test]
async fn vault_recovery_passkey_served_cards_regenerate_byte_for_byte() {
    let root = corpus(SERVED);
    let expected = served::generate().await;
    let actual: BTreeSet<_> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(actual, expected.keys().cloned().collect());
    for (name, bytes) in expected {
        assert_eq!(fs::read(root.join(&name)).unwrap(), bytes, "{name}");
    }
}
