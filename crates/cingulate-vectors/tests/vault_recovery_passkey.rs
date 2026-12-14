#[allow(dead_code)]
#[path = "support/phone.rs"]
mod phone;
mod support;
#[allow(dead_code)]
#[path = "support/watch_pending.rs"]
mod watch_pending;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_decode::ConsentRequest;
use ck_cingulate::Stamp;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{HandlerOutcome, RouteBindRequest, RouteHandle};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    BindIdentity, Principal, RouteTarget,
};
use support::{corpus, stamp, vector, worker::principal, Fixture};
use watch_pending::{Watch, INSTANCE};

const CORPUS: &str = "vault-recovery-passkey-synthetic-v1";
const FEATURE: &str = "vault-recovery-passkey";
const SERVED: &str = "vault-recovery-passkey-served-v1";
const FILING_INPUT: &str = "card.filing.json";
const FILED_AT: i64 = 1_800_000_000_000;
const DEADLINE: i64 = 1_800_000_600_000;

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
    let mut extra = filing(&canonical);
    extra["vault_recovery_passkey"]["source"] = json!("unexpected");
    assert_refusal("extra nested filing member", extra, "filing fields");
}

#[tokio::test]
async fn vault_recovery_passkey_serves_only_production_phones_with_its_renderer() {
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
    let mut hidden = Watch::open(&f.handler, &desktop, features.clone());
    assert_eq!(watch.next_value().await, json!({"type":"reread"}));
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
    assert_eq!(card["prompt"], "For computer 0123abcd. Your phone makes a passkey file that can restore this computer's vault.");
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

    for (reader, features) in [
        (&desktop, features.clone()),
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
    for w in [watch, hidden] {
        w.unsubscribe();
        assert!(matches!(w.outcome().await, HandlerOutcome::Streamed));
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
    const FULL_FEATURES: [&str; 8] = [
        "option-group",
        "secret-use-approval",
        "manifest-binding-approval",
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

#[derive(Default)]
struct ServedFiles(BTreeMap<String, Vec<u8>>);

impl ServedFiles {
    fn add(&mut self, name: &str, bytes: Vec<u8>) {
        assert!(self.0.insert(name.into(), bytes).is_none(), "{name}");
    }

    async fn call(
        &mut self,
        name: &str,
        f: &Fixture,
        stamp: &Stamp,
        method: &str,
        params: Value,
    ) -> Value {
        let request = serde_json::to_vec(&json!({"method":method,"params":params})).unwrap();
        let reply = match f.handler.handle_stamped(stamp, &request).await {
            HandlerOutcome::Response(bytes) => bytes,
            error => watch_pending::refusal(error),
        };
        let value = serde_json::from_slice(&reply).unwrap();
        self.add(&format!("{name}-request.json"), request);
        self.add(&format!("{name}-reply.json"), reply);
        value
    }

    async fn changed(&mut self, name: &str, watch: &mut Watch, card: &Value) {
        let item = watch.next().await;
        let value: Value = serde_json::from_slice(&item).unwrap();
        assert_eq!(value["type"], "changed", "{name}");
        assert_eq!(&value["card"], card, "{name}");
        self.add(name, item);
    }

    fn check(mut self, root: &Path) {
        self.add("README.md", fs::read(root.join("README.md")).unwrap());
        let sums = self
            .0
            .iter()
            .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
            .collect::<String>();
        self.add("SHA256SUMS", sums.into_bytes());
        if std::env::var_os("CK_EMIT_VAULT_RECOVERY_PASSKEY_VECTORS").is_some() {
            for (name, bytes) in &self.0 {
                if !matches!(name.as_str(), "README.md" | FILING_INPUT) {
                    fs::write(root.join(name), bytes).unwrap();
                }
            }
        }
        let actual: BTreeSet<_> = fs::read_dir(root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(actual, self.0.keys().cloned().collect());
        for (name, bytes) in self.0 {
            assert_eq!(fs::read(root.join(&name)).unwrap(), bytes, "{name}");
        }
    }
}

async fn served_fixture() -> Fixture {
    let f = Fixture::open(None).await;
    f.clock.set(FILED_AT);
    f.pin_store_instance(INSTANCE);
    f
}

async fn serve_filing(f: &Fixture, owner: &Stamp, request: &[u8]) -> (Vec<u8>, String) {
    let reply = match f.handler.handle_stamped(owner, request).await {
        HandlerOutcome::Response(bytes) => bytes,
        other => panic!("tagged filing did not succeed: {other:?}"),
    };
    let envelope: Value = serde_json::from_slice(&reply).unwrap();
    let id = envelope["result"]["elicitation_id"]
        .as_str()
        .expect("filing reply has a string elicitation_id");
    // The vault's card.filed.json pins a substitute ID in the unwrapped body.
    assert_eq!(envelope, json!({"result":{"elicitation_id":id}}));
    (reply, id.into())
}

async fn ready_watch(f: &Fixture, phone: &Stamp, features: &Value) -> Watch {
    let mut watch = Watch::open(&f.handler, phone, features.clone());
    assert_eq!(watch.next_value().await, json!({"type":"reread"}));
    watch
}

async fn close_watch(watch: Watch) {
    watch.unsubscribe();
    assert!(matches!(watch.outcome().await, HandlerOutcome::Streamed));
}

#[tokio::test]
async fn vault_recovery_passkey_served_cards_regenerate_byte_for_byte() {
    let root = corpus(SERVED);
    let filing = fs::read(root.join(FILING_INPUT)).unwrap();
    assert_eq!(
        format!("{:x}", Sha256::digest(&filing)),
        "c69445b4d215f6fc8309bad0b4b27d35754ec17bb37af7c0e501e12ee502c08f"
    );
    let params: Value = serde_json::from_slice(&filing).unwrap();
    assert!(params.get("require_presence").is_none());
    // Embed the vault's exact bytes rather than reserializing the params.
    let mut filing_request = br#"{"method":"consent.request","params":"#.to_vec();
    filing_request.extend_from_slice(&filing);
    filing_request.push(b'}');

    let mut files = ServedFiles::default();
    files.add(FILING_INPUT, filing);
    let owner = bind("claustrum", principal("claustrum"), RouteBindPeer::new());
    let production = phone(Some("production"));
    let features = json!({"clientFeatures":[FEATURE]});
    let f = served_fixture().await;
    let mut watch = ready_watch(&f, &production, &features).await;
    let (filed, id) = serve_filing(&f, &owner, &filing_request).await;
    files.add(
        "recovery-passkey-filing-request.json",
        filing_request.clone(),
    );
    files.add("recovery-passkey-filing-reply.json", filed.clone());
    let get = json!({"elicitationId":id, "clientFeatures":[FEATURE]});
    let card = files
        .call("phone-get", &f, &production, "consent.get", get.clone())
        .await["result"]
        .clone();
    assert_eq!(card["state"], "pending");
    assert_eq!(card["default"], "decline");
    assert_eq!(card["expiresAtMs"], DEADLINE);
    assert_eq!(
        card["vaultRecoveryPasskey"],
        params["vault_recovery_passkey"]
    );
    assert!(card.get("requirePresence").is_none());
    let list = files
        .call(
            "phone-list",
            &f,
            &production,
            "consent.list_pending",
            features.clone(),
        )
        .await;
    assert_eq!(list["result"]["records"], json!([card]));
    files
        .changed("recovery-passkey-watch-created.json", &mut watch, &card)
        .await;
    close_watch(watch).await;

    let simulator = bind(
        "fed-sim:11111111111111111111111111111111",
        principal("callosum"),
        RouteBindPeer::new(),
    );
    for (name, reader, declarations, sim) in [
        ("phone-no-feature", &production, json!({}), false),
        (
            "development-phone",
            &phone(Some("development")),
            features.clone(),
            false,
        ),
        ("simulator", &simulator, features.clone(), true),
        ("desktop", &desktop(), features.clone(), false),
    ] {
        let list = files
            .call(
                &format!("{name}-list"),
                &f,
                reader,
                "consent.list_pending",
                declarations.clone(),
            )
            .await;
        if sim {
            assert_eq!(list["code"], "elicitation_operator_required");
        } else {
            assert_eq!(list["result"]["records"], json!([]), "{name}");
        }
        let mut get = declarations;
        get["elicitationId"] = json!(id);
        let reply = files
            .call(
                &format!("{name}-get"),
                &f,
                reader,
                "consent.get",
                get.clone(),
            )
            .await;
        let (get_code, answer_code) = if sim {
            (
                "elicitation_requester_refused",
                "elicitation_operator_required",
            )
        } else {
            (
                "elicitation_not_found",
                "elicitation_vault_recovery_passkey_required",
            )
        };
        assert_eq!(reply["code"], get_code, "{name}");
        get["choiceId"] = json!("allow");
        let reply = files
            .call(
                &format!("answer-refused-{name}"),
                &f,
                reader,
                "consent.answer",
                get,
            )
            .await;
        assert_eq!(reply["code"], answer_code, "{name}");
    }

    // Independent stores let both choices settle the original filing, unchanged.
    let allow = served_fixture().await;
    assert_eq!(
        serve_filing(&allow, &owner, &filing_request).await,
        (filed.clone(), id.clone())
    );
    for (choice, f) in [("decline", f), ("allow", allow)] {
        f.clock.set(FILED_AT + 1);
        let reply = files
            .call(
                &format!("answer-phone-{choice}"),
                &f,
                &production,
                "consent.answer",
                answer(&id, choice),
            )
            .await;
        let result = &reply["result"];
        assert_eq!(result["ok"], true);
        assert_eq!(result["elicitation"]["answeredChoiceId"], choice);
    }

    for (state, settled_at) in [("expired", DEADLINE), ("withdrawn", FILED_AT + 1)] {
        let f = served_fixture().await;
        let mut watch = ready_watch(&f, &production, &features).await;
        assert_eq!(
            serve_filing(&f, &owner, &filing_request).await,
            (filed.clone(), id.clone())
        );
        assert_eq!(watch.next_value().await["card"], card);
        f.clock.set(settled_at);
        if state == "withdrawn" {
            let reply = files
                .call(
                    "requester-withdraw",
                    &f,
                    &owner,
                    "consent.withdraw",
                    json!({"elicitation_id":id}),
                )
                .await;
            assert_eq!(reply["result"]["state"], state);
        }
        let list = files
            .call(
                &format!("{state}-phone-list"),
                &f,
                &production,
                "consent.list_pending",
                features.clone(),
            )
            .await;
        assert_eq!(list["result"]["records"], json!([]));
        let reply = files
            .call(
                &format!("{state}-phone-get"),
                &f,
                &production,
                "consent.get",
                get.clone(),
            )
            .await;
        let tombstone = &reply["result"];
        assert_eq!(tombstone["state"], state);
        assert_eq!(tombstone["answeredAtMs"], settled_at);
        assert!(tombstone.get("answeredChoiceId").is_none());
        files
            .changed(
                &format!("recovery-passkey-watch-{state}.json"),
                &mut watch,
                tombstone,
            )
            .await;
        close_watch(watch).await;

        let choices: &[&str] = if state == "expired" {
            &["allow"]
        } else {
            &["allow", "decline"]
        };
        for choice in choices {
            let reply = files
                .call(
                    &format!("answer-after-{state}-{choice}"),
                    &f,
                    &production,
                    "consent.answer",
                    answer(&id, choice),
                )
                .await;
            if state == "expired" {
                assert_eq!(reply["code"], "elicitation_expired");
            } else {
                assert_eq!(
                    reply["result"],
                    json!({"ok":false,"code":"conflict","elicitation":tombstone})
                );
            }
        }
    }

    files.check(&root);
}
