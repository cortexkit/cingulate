#[allow(dead_code)]
#[path = "support/broker_action.rs"]
mod broker_action;
#[path = "support/config_plan.rs"]
mod config_plan;
#[path = "support/flow_secrets.rs"]
mod flow_secrets;
#[path = "support/forwarded_secrets.rs"]
mod forwarded_secrets;
#[path = "support/manifest_binding.rs"]
mod manifest_binding;
#[allow(dead_code)]
#[path = "support/phone.rs"]
mod phone;
#[path = "support/secret_use.rs"]
mod secret_use;
mod support;
#[allow(dead_code)]
#[path = "support/watch_pending.rs"]
mod watch_pending;

use std::{collections::BTreeMap, fs, time::Duration};

use ck_cingulate::Stamp;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::HandlerOutcome;
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    Principal,
};
use support::Fixture;
use watch_pending::Watch;

const SECRET: &str = "secret-use-approval";
const MANIFEST: &str = "manifest-binding-approval";

fn desktop_peer() -> RouteBindPeer {
    RouteBindPeer::new().with_operator_app(Some(OperatorApp::new("alfonso-desktop", 1)))
}

fn desktop() -> Stamp {
    Stamp::from_bind(&broker_action::bind("desktop", Principal::Direct).with_peer(desktop_peer()))
}

fn direct() -> Stamp {
    Stamp::from_bind(&broker_action::bind("desktop", Principal::Direct))
}

fn broker_filer() -> Stamp {
    broker_action::filer("aft", Some(broker_action::AGENT), 7)
}

async fn file_sample_secret(f: &Fixture, item: usize) -> String {
    let sample = &secret_use::vector("batch-omitted")["statements"][item];
    let mut statement = secret_use::decoded(&sample["statement_b64url"]);
    statement["request_expires_at_ms"] = json!(manifest_binding::NOW + 600_000);
    f.request(
        &secret_use::filer("aft", statement["agent_id"].as_str()),
        secret_body(&statement),
    )
    .await
}

fn secret_body(statement: &Value) -> Value {
    json!({"kind":"secret_use", "secret_use":{"items":[{
        "request_id":statement["request_id"], "statement_b64url":secret_use::encoded(statement)
    }]}})
}

fn answer(id: &str, choice: &str, feature: &str) -> Value {
    json!({"elicitationId":id,"choiceId":choice,"clientFeatures":[feature]})
}

fn assert_desktop_answer(reply: &Value, choice: &str) {
    assert_eq!(reply["ok"], true, "{reply}");
    let card = &reply["elicitation"];
    assert_eq!(card["state"], "answered");
    assert_eq!(card["answeredChoiceId"], choice);
    assert_eq!(card["answeredSurface"], "operator_app");
    assert!(card.get("answeredDevice").is_none());
}

#[tokio::test]
async fn trusted_desktop_lists_watches_gets_and_answers_vault_cards() {
    let aft = secret_use::filer("aft", Some("agent-A"));
    let flow_filer = secret_use::filer("prefrontal-core", None);
    let local: Value = serde_json::from_slice(include_bytes!(
        "../../../test-vectors/secret-local-use-v1.2/vectors.json"
    ))
    .unwrap();
    let local = &local["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case"] == "sudo_password-local")
        .unwrap()["statement"]["json"];
    let v3: Value = serde_json::from_slice(include_bytes!(
        "../../../test-vectors/secret-statements-v3/secret-approval-v3.json"
    ))
    .unwrap();
    let v3 = &v3["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case"] == "local-lone-wildcard-no-prefix")
        .unwrap()["statement"];
    let desktop = desktop();
    for (name, owner, body, choice, feature, now) in [
        (
            "secret-use v1",
            aft.clone(),
            secret_use::body("approval"),
            "allow",
            SECRET,
            secret_use::NOW,
        ),
        (
            "secret-use v2",
            aft.clone(),
            forwarded_secrets::use_body(&forwarded_secrets::USE_CASES[..1]),
            "allow",
            SECRET,
            secret_use::NOW,
        ),
        (
            "secret-use v3",
            aft,
            secret_body(v3),
            "allow",
            SECRET,
            secret_use::NOW,
        ),
        (
            "local-use",
            secret_use::filer("aft", local["agent_id"].as_str()),
            secret_body(local),
            "allow",
            SECRET,
            secret_use::NOW,
        ),
        (
            "secret-bearing flow install",
            flow_filer,
            flow_secrets::body(),
            "install",
            SECRET,
            secret_use::NOW,
        ),
        (
            "manifest binding",
            manifest_binding::filer(),
            manifest_binding::body(),
            "allow",
            MANIFEST,
            manifest_binding::NOW,
        ),
    ] {
        let f = secret_use::fixture().await;
        f.clock.set(now);
        let features = json!({"clientFeatures":[feature]});
        let mut watch = Watch::open(&f.handler, &desktop, features.clone());
        assert_eq!(watch.next_value().await, json!({"type":"reread"}));
        let id = f.request(&owner, body).await;
        let list = f.ok(&desktop, "consent.list_pending", features).await;
        assert_eq!(list["records"][0]["elicitationId"], id, "{name}");
        let get = f
            .ok(
                &desktop,
                "consent.get",
                json!({"elicitationId":id,"clientFeatures":[feature]}),
            )
            .await;
        let changed = watch.next_value().await;
        assert_eq!(changed["type"], "changed", "{name}");
        assert_eq!(changed["card"], get, "{name}");

        let notice: String = f
            .sql()
            .query_row("SELECT body_json FROM access_notices", [], |row| row.get(0))
            .unwrap();
        let notice: Value = serde_json::from_str(&notice).unwrap();
        assert_eq!(notice["purpose"], "escalated", "{name}");
        assert_eq!(notice["fields"]["phone_only"], true, "{name}");

        let mut extra = answer(&id, choice, feature);
        extra["unexpected"] = json!(true);
        let refusal = f.call(&desktop, "consent.answer", extra).await.unwrap_err();
        assert_eq!(refusal["code"], "invalid_params", "{name}");
        assert!(
            f.call(
                &secret_use::phone(secret_use::DEVICE),
                "consent.answer",
                answer(&id, choice, feature),
            )
            .await
            .is_err(),
            "{name}: a phone still needs an envelope for Allow"
        );
        let reply = f
            .ok(&desktop, "consent.answer", answer(&id, choice, feature))
            .await;
        assert_desktop_answer(&reply, choice);
        let stored = f.stored_record(&id);
        assert!(stored.secret_use_answer.is_none(), "{name}");
        assert!(stored.manifest_binding_answer.is_none(), "{name}");
        assert_eq!(watch.next_value().await["card"], reply["elicitation"]);
        watch.unsubscribe();
        watch.outcome().await;
    }
}

#[tokio::test]
async fn protected_vault_cards_require_desktop_trust_and_matching_features() {
    let f = manifest_binding::fixture().await;
    let secret = file_sample_secret(&f, 0).await;
    let manifest = f
        .request(&manifest_binding::filer(), manifest_binding::body())
        .await;
    let before = f.rows();
    let desktop = desktop();
    let features = json!([SECRET, MANIFEST]);
    let list = f
        .ok(
            &desktop,
            "consent.list_pending",
            json!({"clientFeatures":features}),
        )
        .await;
    assert_eq!(list["records"].as_array().unwrap().len(), 2);

    let scoped = Stamp::from_bind(
        &broker_action::bind("desktop", Principal::Direct)
            .with_scope(broker_filer().scope.unwrap())
            .with_peer(desktop_peer()),
    );
    let federated = Stamp::from_bind(
        &broker_action::bind(
            "fed-computer:22222222222222222222222222222222",
            Principal::Direct,
        )
        .with_peer(desktop_peer()),
    );
    for (caller, declared) in [
        (direct(), features.clone()),
        (scoped, features.clone()),
        (federated, features),
        (desktop.clone(), json!([])),
    ] {
        let list = f
            .call(
                &caller,
                "consent.list_pending",
                json!({"clientFeatures":declared,"if_revision":list["revision"]}),
            )
            .await;
        if let Ok(list) = list {
            assert_eq!(list["records"], json!([]), "{list}");
        }
        for id in [&secret, &manifest] {
            assert!(f
                .call(
                    &caller,
                    "consent.get",
                    json!({"elicitationId":id,"clientFeatures":declared}),
                )
                .await
                .is_err());
            for choice in ["allow", "decline"] {
                assert!(f
                    .call(
                        &caller,
                        "consent.answer",
                        json!({"elicitationId":id,"choiceId":choice,"clientFeatures":declared}),
                    )
                    .await
                    .is_err());
            }
        }
    }
    assert_eq!(f.rows(), before, "refusals must leave both cards pending");
}

async fn capture(
    files: &mut BTreeMap<String, Vec<u8>>,
    name: &str,
    f: &Fixture,
    stamp: &Stamp,
    method: &str,
    params: Value,
) -> Result<Value, Value> {
    let request = serde_json::to_vec(&json!({"method":method,"params":params})).unwrap();
    let outcome = tokio::time::timeout(
        Duration::from_secs(5),
        f.handler.handle_stamped(stamp, &request),
    )
    .await
    .expect("operator request returned within 5 s");
    files.insert(format!("{name}-request.json"), request);
    match outcome {
        HandlerOutcome::Response(bytes) => {
            let reply: Value = serde_json::from_slice(&bytes).unwrap();
            files.insert(format!("{name}-reply.json"), bytes);
            Ok(reply["result"].clone())
        }
        HandlerOutcome::Error { code, message } => {
            let refusal = json!({"code":code,"message":message});
            files.insert(
                format!("{name}-refusal.json"),
                serde_json::to_vec(&refusal).unwrap(),
            );
            Err(refusal)
        }
        other => panic!("{method}: {other:?}"),
    }
}

#[tokio::test]
async fn desktop_vault_cards_vectors_match_real_handler() {
    let root = support::corpus("desktop-vault-cards-v1");
    let f = manifest_binding::fixture().await;
    f.pin_store_instance(watch_pending::INSTANCE);
    let desktop = desktop();
    let secret = file_sample_secret(&f, 0).await;
    let manifest = f
        .request(&manifest_binding::filer(), manifest_binding::body())
        .await;
    let mut files = BTreeMap::new();
    let features = json!({"clientFeatures":[SECRET, MANIFEST]});
    let list = capture(
        &mut files,
        "desktop-list-pending",
        &f,
        &desktop,
        "consent.list_pending",
        features.clone(),
    )
    .await
    .unwrap();
    assert_eq!(list["records"].as_array().unwrap().len(), 2);
    assert_eq!(list["records"][0]["elicitationId"], secret);
    assert_eq!(list["records"][1]["elicitationId"], manifest);
    let refusal = capture(
        &mut files,
        "direct-list-pending",
        &f,
        &direct(),
        "consent.list_pending",
        features,
    )
    .await
    .unwrap_err();
    assert_eq!(refusal["code"], "elicitation_operator_required");

    let before = f.rows();
    let mut extra = answer(&secret, "allow", SECRET);
    extra["envelope_b64url"] = json!("AQID");
    let refusal = capture(
        &mut files,
        "extra-member",
        &f,
        &desktop,
        "consent.answer",
        extra,
    )
    .await
    .unwrap_err();
    assert_eq!(refusal["code"], "invalid_params");
    assert_eq!(f.rows(), before);

    let decline = file_sample_secret(&f, 1).await;
    for (name, id, feature, choice) in [
        ("secret-use-allow", secret, SECRET, "allow"),
        ("manifest-binding-allow", manifest, MANIFEST, "allow"),
        ("secret-use-decline", decline, SECRET, "decline"),
    ] {
        let reply = capture(
            &mut files,
            name,
            &f,
            &desktop,
            "consent.answer",
            answer(&id, choice, feature),
        )
        .await
        .unwrap();
        assert_desktop_answer(&reply, choice);
    }

    let f = broker_action::fixture().await;
    let broker = f
        .request(
            &broker_filer(),
            broker_action::filing(&broker_action::statement(false)),
        )
        .await;
    let config = f.request(&config_plan::filer(), config_plan::body()).await;
    let before = f.rows();
    let refusal = capture(
        &mut files,
        "broker-action-answer",
        &f,
        &desktop,
        "consent.answer",
        answer(&broker, "allow", broker_action::FEATURE),
    )
    .await
    .unwrap_err();
    assert_eq!(
        refusal["code"],
        "elicitation_broker_action_approval_required"
    );
    let refusal = f
        .call(
            &desktop,
            "consent.answer",
            answer(&config, "approve", "config-plan"),
        )
        .await
        .unwrap_err();
    assert_eq!(refusal["code"], "elicitation_invalid_request");
    assert!(refusal["message"]
        .as_str()
        .unwrap()
        .contains("config_plan approve requires statement and signature_b64url"));
    let list = f
        .ok(
            &desktop,
            "consent.list_pending",
            json!({"clientFeatures":[broker_action::FEATURE,"config-plan"]}),
        )
        .await;
    assert_eq!(list["records"].as_array().unwrap().len(), 1);
    assert_eq!(list["records"][0]["elicitationId"], config);
    assert_eq!(f.rows(), before);

    files.insert(
        "README.md".into(),
        fs::read(root.join("README.md")).unwrap(),
    );
    let sums = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect::<String>();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    if std::env::var_os("CK_EMIT_DESKTOP_VAULT_CARDS_VECTORS").is_some() {
        for (name, bytes) in &files {
            if name != "README.md" {
                fs::write(root.join(name), bytes).unwrap();
            }
        }
    }
    let mut actual: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    actual.sort_unstable();
    assert!(actual.iter().eq(files.keys()), "corpus file coverage");
    for (name, bytes) in files {
        assert_eq!(fs::read(root.join(&name)).unwrap(), bytes, "{name}");
    }
}
