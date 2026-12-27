//! Signed permissions on ordinary cards, with real signatures.

use std::sync::atomic::{AtomicBool, Ordering};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ck_cingulate::{PermissionsCallError, PermissionsCatalog, PermissionsRuntime};
use cortexkit_fleet_records::{
    fingerprint, list_signing_input, signing_input, verify, Context, DeviceKey, KeyBook, Kind,
    Record, Signer,
};
use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};

use super::*;

#[allow(dead_code)]
#[path = "../../../cingulate-vectors/tests/support/option_grant_input.rs"]
mod input;
use input::{email_card, grant_id, holder, install_card, section, Permission, PACKAGE};

#[path = "option_grants/tap.rs"]
mod tap;

const NOW: i64 = 1_000;

fn features() -> Value {
    json!(["option-grant", "option-presence"])
}

struct Device {
    key: SigningKey,
    fingerprint: String,
}

impl Device {
    fn new(scalar: u8) -> Self {
        let key = SigningKey::from_slice(&[scalar; 32]).unwrap();
        let public = key.verifying_key().to_encoded_point(false);
        Self {
            fingerprint: fingerprint(public.as_bytes()),
            key,
        }
    }

    fn public_key(&self) -> Vec<u8> {
        let public = self.key.verifying_key().to_encoded_point(false);
        public.as_bytes().to_vec()
    }

    fn signer(&self) -> Signer {
        Signer::Device {
            fingerprint: self.fingerprint.clone(),
        }
    }

    fn signature(&self, text: &[u8]) -> String {
        let signature: Signature = self.key.sign(text);
        URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes())
    }

    /// The answer members that sign these served permissions.
    fn sign(&self, grants: &[&Value]) -> Value {
        let records: Vec<_> = grants.iter().map(|grant| record(grant)).collect();
        match records.as_slice() {
            [one] => json!({"grantSignatures": [{
                "grant_id": id_of(one),
                "signer": self.fingerprint,
                "signature_b64url": self.signature(&signing_input(one, &self.signer())),
            }]}),
            several => {
                let mut digests: Vec<_> = several
                    .iter()
                    .map(|record| record.canonical_digest().unwrap())
                    .collect();
                digests.sort();
                let text = list_signing_input(&digests, &self.signer()).unwrap();
                json!({"grantListSignature": {
                    "signer": self.fingerprint,
                    "digests": digests,
                    "signature_b64url": self.signature(&text),
                }})
            }
        }
    }

    fn known(&self) -> Value {
        json!({"fingerprint": self.fingerprint, "registered_at_ms": 1,
            "public_key_b64url": URL_SAFE_NO_PAD.encode(self.public_key())})
    }
}

impl KeyBook for Device {
    fn device(&self, fingerprint: &str) -> Option<DeviceKey> {
        (fingerprint == self.fingerprint).then(|| DeviceKey {
            public_key: self.public_key(),
            registered_at_ms: 1,
            removed_after: None,
        })
    }

    fn computer(&self, _: &str) -> Vec<[u8; 32]> {
        vec![]
    }
}

fn record(grant: &Value) -> Record {
    let bytes = URL_SAFE_NO_PAD
        .decode(grant["record_b64url"].as_str().unwrap())
        .unwrap();
    Record::decode(&bytes).unwrap()
}

fn id_of(record: &Record) -> String {
    let Record::Grant(grant) = record else {
        panic!("a grant record")
    };
    grant.id.clone()
}

/// Read a container as the module does that enforces the permission.
fn check_container(container: &Value, grant: &Value, device: &Device) {
    let bytes = URL_SAFE_NO_PAD
        .decode(container["container_b64url"].as_str().unwrap())
        .unwrap();
    let verified = verify(
        &bytes,
        &Context {
            expected_kinds: &[Kind::Grant],
            fleet_id: &"12".repeat(16),
            machine_id: input::STUDIO,
            now_ms: NOW as u64,
            keys: device,
            first_apply: true,
        },
    )
    .unwrap();
    assert_eq!(verified.record, record(grant));
    assert_eq!(container["grant_id"], id_of(&verified.record));
}

/// Connected Devices and the module list. The key book can be missing.
#[derive(Default)]
struct Service {
    keys: Mutex<Option<Value>>,
    reads_lists: AtomicBool,
    /// The setting becomes stricter for this one while the key book is read.
    stricter: Mutex<Option<Handler>>,
}

impl Service {
    /// The reply of a Connected Devices that knows no second keys.
    fn know(&self, devices: Value) {
        *self.keys.lock().unwrap() = Some(json!({"devices": devices, "computers": []}));
    }

    fn know_both(&self, devices: Value, tap_devices: Value) {
        *self.keys.lock().unwrap() =
            Some(json!({"devices": devices, "computers": [], "tap_devices": tap_devices}));
    }
}

#[async_trait]
impl PermissionsRuntime for Service {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        let provides: &[&str] = if self.reads_lists.load(Ordering::SeqCst) {
            &["signature-list/v1"]
        } else {
            &[]
        };
        let modules: Vec<_> = ["callosum", "plexus"]
            .map(|module| {
                json!({"module_id":module,"roles":[],"control_ops":[],
                    "capabilities":{"provides":provides,"requires":[],"must_never_reach":[]}})
            })
            .into();
        Ok(PermissionsCatalog {
            list: serde_json::from_value(json!({"generation":1,"modules":modules})).unwrap(),
            complete: Some(true),
        })
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        assert_eq!(module, "callosum");
        if method == "callosum.fleet_keybook_read" {
            assert_eq!(params, json!({}));
            let stricter = self.stricter.lock().unwrap().take();
            if let Some(handler) = stricter {
                card_check::set(&handler, "tap_and_check").await;
            }
            return self
                .keys
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| PermissionsCallError::Refused("not_admitted".into()));
        }
        if method == "callosum.device_names" {
            return Err(PermissionsCallError::Refused("not_admitted".into()));
        }
        assert_eq!(method, "callosum.computers_read");
        Ok(json!({
            "self":{"machine_id":input::STUDIO,"fingerprint":"78".repeat(32),"name":"Studio"},
            "computers":[{"machine_id":input::LAPTOP,"fingerprint":"90".repeat(32),"name":"Laptop"}]
        }))
    }
}

struct Cards {
    f: Fixture,
    service: Arc<Service>,
    device: Device,
    phone: Stamp,
}

impl Cards {
    async fn open() -> Self {
        let f = Fixture::open(Some("m1")).await;
        let service = Arc::new(Service::default());
        f.handler.set_permissions_runtime(service.clone());
        Self {
            f,
            service,
            device: Device::new(7),
            phone: bound_surface(
                Principal::Reserved {
                    module_id: "callosum".into(),
                },
                &format!("fed-phone:{}", "ab".repeat(16)),
            ),
        }
    }

    async fn file(&self, card: Value) -> String {
        self.f.request(&carrier(), card).await
    }

    async fn refuse(&self, filer: &Stamp, card: Value) -> String {
        let code = "elicitation_invalid_request";
        self.f
            .unchanged_error(filer, "consent.request", card, code)
            .await
    }

    async fn card(&self, id: &str, features: Value) -> Value {
        let params = json!({"elicitationId": id, "clientFeatures": features});
        ok(&self.f.handler, &self.phone, "consent.get", params).await
    }

    async fn picked(&self, id: &str, selections: &Value) -> Value {
        let params = json!({"elicitationId": id, "picksDigest": "picks-1",
            "selections": selections, "clientFeatures": features()});
        ok(
            &self.f.handler,
            &self.phone,
            "consent.picked_grants",
            params,
        )
        .await
    }

    fn params(&self, id: &str, choice: &str, selections: Option<&Value>, signed: Value) -> Value {
        let mut params = json!({"elicitationId": id, "choiceId": choice,
            "clientFeatures": features()});
        if let Some(selections) = selections {
            params["selections"] = selections.clone();
            params["picksDigest"] = json!("picks-1");
        }
        for (member, value) in signed.as_object().into_iter().flatten() {
            params[member] = value.clone();
        }
        params
    }

    async fn answer(&self, params: Value) -> Value {
        ok(&self.f.handler, &self.phone, "consent.answer", params).await
    }

    /// An answer that must be refused, leave the card open and queue nothing.
    async fn refused(&self, params: Value) -> String {
        let id = params["elicitationId"].as_str().unwrap().to_owned();
        let message = self
            .f
            .unchanged_error(
                &self.phone,
                "consent.answer",
                params,
                "elicitation_invalid_answer",
            )
            .await;
        assert_eq!(self.card(&id, features()).await["state"], "pending");
        assert!(self.outbox().is_empty());
        message
    }

    async fn requester(&self, method: &str, params: Value) -> Value {
        ok(&self.f.handler, &carrier(), method, params).await
    }

    async fn read_back(&self, id: &str) -> Value {
        self.requester("consent.get", json!({"elicitation_id": id}))
            .await
    }

    fn outbox(&self) -> Vec<(String, String)> {
        let db = self.f.db();
        let mut rows = db
            .prepare("SELECT grant_id, state FROM grant_card_outbox ORDER BY grant_id")
            .unwrap();
        rows.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }
}

fn always() -> Value {
    email_card(Permission::new(1, "plexus", NOW).filed())
}

/// "Install", with a permission of its own, for Gmail and Chat.
fn install() -> Value {
    let mut chat = section("chat", 3, "plexus", NOW);
    chat["grant"]["records"] = json!([
        {"grant_id": grant_id(3), "holders": {"cedar": holder("cedar")}},
        {"grant_id": grant_id(4), "holders": {"marble": holder("marble")}},
    ]);
    install_card(vec![section("gmail", 2, "plexus", NOW), chat])
}

fn queued(ids: &[u8]) -> Vec<(String, String)> {
    ids.iter()
        .map(|id| (grant_id(*id), "unpublished".to_owned()))
        .collect()
}

#[tokio::test]
async fn an_app_without_the_feature_gets_the_local_label_and_no_permission() {
    let c = Cards::open().await;
    let mut card = install();
    card["options"][0]["local_label"] = json!("Install on this computer");
    let mut grant = Permission::new(1, "plexus", NOW).filed();
    grant["subject_names"] = json!({PACKAGE: "Gmail"});
    card["options"][0]["grant"] = grant.clone();
    let id = c.file(card).await;

    let new = c.card(&id, features()).await;
    let option = &new["options"][0];
    assert_eq!(option["label"], "Install");
    assert!(option.get("local_label").is_none());
    assert_eq!(option["grant"]["record_b64url"], grant["record_b64url"]);
    assert_eq!(option["grant"]["payload_b64url"], grant["payload_b64url"]);
    assert_eq!(option["grant"]["signing"], "check");
    assert!(option["grant"].get("subject_names").is_none());
    let row = &option["grant"]["card"]["rows"][0];
    assert_eq!(row["subject"]["name"], "Gmail");
    assert_eq!(row["subject"]["name_source"], "guard");
    assert_eq!(option["grant"]["card"]["computers"][0]["name"], "Studio");
    for section in new["cardPicks"]["sections"].as_array().unwrap() {
        assert_eq!(section["signsGrants"], true);
        assert!(section.get("grant").is_none());
    }
    assert_eq!(new["signatureList"], false);
    c.service.reads_lists.store(true, Ordering::SeqCst);
    assert_eq!(c.card(&id, features()).await["signatureList"], true);

    let old = c.card(&id, json!(["option-presence"])).await;
    assert_eq!(
        old["options"][0],
        json!({"id": "install", "label": "Install on this computer", "effect": "grant"})
    );
    assert!(old.get("signatureList").is_none());
    let text = old.to_string();
    for hidden in ["signsGrants", "record_b64url", "grant_id", "local_label"] {
        assert!(!text.contains(hidden), "{hidden}: {text}");
    }

    let list = |features: Value| {
        let params = json!({"clientFeatures": features});
        async { ok(&c.f.handler, &c.phone, "consent.list_pending", params).await }
    };
    let (new_list, old_list) = (
        list(features()).await,
        list(json!(["option-presence"])).await,
    );
    assert_eq!(new_list["records"][0], c.card(&id, features()).await);
    assert_eq!(old_list["records"][0], old);
    assert_ne!(new_list["revision"], old_list["revision"]);
}

/// The real cards of Service Connections for a call of a tool and for an email, from
/// the filing to the signed permission that it reads back.
#[tokio::test]
async fn a_lasting_choice_of_service_connections_is_signed_and_read_back() {
    let recorded: Value = serde_json::from_str(include_str!(
        "../fixtures/service-shared-always-allow-v1/answer-signed.json"
    ))
    .unwrap();
    for (filing, choice, subject, on_computer) in [
        (
            include_str!("../fixtures/service-shared-always-allow-v1/card-tool.json"),
            "always_action",
            "Mail",
            "Always allow Cedar to use this tool on this computer",
        ),
        (
            include_str!("../fixtures/service-shared-always-allow-v1/card-email.json"),
            "always_exact",
            "Mail (me@example.com)",
            "Always allow Cedar to email anna@example.com on this computer",
        ),
    ] {
        let filing: Value = serde_json::from_str(filing).unwrap();
        let filed = &filing["request"]["params"];
        let c = Cards::open().await;
        c.f.clock.set(1_800_000_000_000);
        c.service.know(json!([c.device.known()]));
        let id = c.file(filed.clone()).await;

        let features = json!([
            "option-grant",
            "option-presence",
            "transient-preview",
            "transient-preview-once"
        ]);
        let card = c.card(&id, features.clone()).await;
        let option = |card: &Value| {
            let options = card["options"].as_array().unwrap();
            options.iter().find(|o| o["id"] == choice).unwrap().clone()
        };
        let grant = &option(&card)["grant"];
        assert_eq!(
            grant["card"]["rows"][0]["subject"]["name"], subject,
            "{grant}"
        );
        assert_eq!(
            option(&card)["label"],
            option(filed)["label"],
            "an app that signs promises every computer"
        );
        let old = json!([
            "option-presence",
            "transient-preview",
            "transient-preview-once"
        ]);
        assert_eq!(option(&c.card(&id, old).await)["label"], on_computer);

        let open = json!({"elicitationId": id, "clientFeatures": features});
        let preview = ok(&c.f.handler, &c.phone, "consent.preview_open", open).await;
        assert_eq!(preview["text"], filed["transient_preview"]["text"]);
        let mut answer = c.params(&id, choice, None, c.device.sign(&[grant]));
        answer["clientFeatures"] = features;
        answer["previewChallenge"] = preview["challenge"].clone();
        let answered = c.answer(answer).await;
        assert_eq!(answered["ok"], true, "{answered}");

        // Everything that the module reads from the answer is there, and the container
        // counts on a computer that it names.
        let back = c.read_back(&id).await;
        for member in recorded["answer"].as_object().unwrap().keys() {
            assert!(back.get(member).is_some(), "{member}: {back}");
        }
        assert_eq!(back["answered_choice_id"], choice);
        let [container] = &back["grant_containers"].as_array().unwrap()[..] else {
            panic!("one permission")
        };
        let bytes = URL_SAFE_NO_PAD
            .decode(container["container_b64url"].as_str().unwrap())
            .unwrap();
        let context = Context {
            expected_kinds: &[Kind::Grant],
            fleet_id: "fleet-example",
            machine_id: "0000000000000000000000000000000b",
            now_ms: 1_800_000_000_000,
            keys: &c.device,
            first_apply: true,
        };
        assert_eq!(verify(&bytes, &context).unwrap().record, record(grant));
        assert_eq!(c.outbox().len(), 1);
    }
}

#[tokio::test]
async fn a_watch_shows_each_app_its_own_view() {
    let c = Cards::open().await;
    for (features, label) in [
        (features(), "Always allow emails to anna@example.com"),
        (
            json!(["option-presence"]),
            "Always allow emails to anna@example.com on this computer",
        ),
    ] {
        let request =
            json!({"method":"consent.watch_pending","params":{"clientFeatures":features}});
        let (send, mut items) = mpsc::unbounded_channel();
        let (handler, phone) = (c.f.handler.clone(), c.phone.clone());
        let watch = tokio::spawn(async move {
            let request = serde_json::to_vec(&request).unwrap();
            handler
                .handle_watch_stamped(&phone, &request, &OperatorWatch(send))
                .await
        });
        assert_eq!(next_operator_item(&mut items).await["type"], "reread");
        let id = c.file(always()).await;
        let item = next_operator_item(&mut items).await;
        assert_eq!(item["card"]["options"][1]["label"], label);
        assert_eq!(item["card"], c.card(&id, features).await);
        watch.abort();
        c.requester("consent.withdraw", json!({"elicitation_id": id}))
            .await;
    }
}

#[tokio::test]
async fn only_the_filer_or_the_provider_of_a_section_may_issue() {
    let c = Cards::open().await;
    let message = c
        .refuse(
            &carrier(),
            email_card(Permission::new(1, "claustrum", NOW).filed()),
        )
        .await;
    assert!(
        message.starts_with("options[1].grant.record_b64url.issuer: "),
        "{message}"
    );
    let from_agents_and_projects = Stamp {
        carried_agent_id: "agent-alf".into(),
        ..stamp("reserved:entorhinal")
    };
    let gmail = |issuer: &str| install_card(vec![section("gmail", 2, issuer, NOW)]);
    // The sections name Plexus as their provider, which counts only where Agents
    // and Projects asks.
    for (filer, issuer, accepted) in [
        (&from_agents_and_projects, "claustrum", false),
        (&stamp("reserved:broca"), "plexus", false),
        (&stamp("direct"), "plexus", false),
        (&from_agents_and_projects, "plexus", true),
    ] {
        let mut filer = filer.clone();
        if filer.principal.as_deref() == Some("reserved:broca") {
            filer.carried_agent_id = "agent-alf".into();
        }
        if accepted {
            c.f.request(&filer, gmail(issuer)).await;
        } else {
            let message = c.refuse(&filer, gmail(issuer)).await;
            assert!(
                message.starts_with("card_picks.sections[0].grant.issuer: "),
                "{message}"
            );
        }
    }
}

#[tokio::test]
async fn a_paired_computer_cannot_file_a_permission_to_sign() {
    let c = Cards::open().await;
    let paired = federated::subject(federated::facts(None));
    for card in [always(), install()] {
        let message = c.refuse(&paired, card).await;
        assert_eq!(
            message,
            "grant: a paired computer can't file permissions to sign"
        );
    }
}

#[tokio::test]
async fn one_signed_choice_queues_its_container_for_every_reader() {
    let c = Cards::open().await;
    let id = c.file(always()).await;
    let grant = c.card(&id, features()).await["options"][1]["grant"].clone();
    let params = c.params(&id, "always_exact", None, c.device.sign(&[&grant]));
    let answered = c.answer(params.clone()).await;
    assert_eq!(
        (&answered["ok"], &answered["alreadyAnswered"]),
        (&json!(true), &json!(false))
    );
    assert!(answered["elicitation"].get("presence").is_none());
    assert_eq!(c.outbox(), queued(&[1]));

    let read = c.read_back(&id).await;
    let containers = read["grant_containers"].as_array().unwrap();
    assert_eq!(containers.len(), 1);
    assert!(containers[0].get("section").is_none());
    check_container(&containers[0], &grant, &c.device);
    let awaited = c
        .requester(
            "consent.await",
            json!({"elicitation_id": id, "timeout_ms": 0}),
        )
        .await;
    let feed = c.requester("consent.answers", json!({"since": 0})).await;
    for reader in [&awaited, &feed["records"][0]] {
        assert_eq!(reader["grant_containers"], read["grant_containers"]);
    }

    // Delivery can settle on a different device's container.
    c.f.db()
        .execute("UPDATE grant_card_outbox SET container=X'01'", [])
        .unwrap();
    assert_eq!(c.answer(params).await["alreadyAnswered"], true);
    let other = Device::new(8).sign(&[&grant]);
    for params in [
        c.params(&id, "always_exact", None, other),
        json!({"elicitationId": id, "choiceId": "always_exact", "clientFeatures": []}),
        c.params(&id, "send", None, json!({})),
    ] {
        assert_eq!(c.answer(params).await["code"], "conflict");
    }
    assert_eq!(c.outbox(), queued(&[1]));
}

#[tokio::test]
async fn an_answer_without_a_signature_is_the_choice_for_this_computer() {
    let c = Cards::open().await;
    let id = c.file(always()).await;
    let local = json!({"elicitationId": id, "choiceId": "always_exact", "clientFeatures": []});
    assert_eq!(c.answer(local.clone()).await["ok"], true);
    assert!(c.outbox().is_empty());
    assert!(c.read_back(&id).await.get("grant_containers").is_none());
    assert_eq!(c.answer(local).await["alreadyAnswered"], true);
    let grant = c.card(&id, features()).await["options"][1]["grant"].clone();
    let signed = c.params(&id, "always_exact", None, c.device.sign(&[&grant]));
    assert_eq!(c.answer(signed).await["code"], "conflict");
    assert!(c.outbox().is_empty());
}

#[tokio::test]
async fn a_settled_card_says_the_same_as_the_history_whichever_app_shows_it() {
    for (signs, label) in [
        (true, "Always allow emails to anna@example.com"),
        (
            false,
            "Always allow emails to anna@example.com on this computer",
        ),
    ] {
        let c = Cards::open().await;
        let id = c.file(always()).await;
        let answer = if signs {
            let grant = c.card(&id, features()).await["options"][1]["grant"].clone();
            c.params(&id, "always_exact", None, c.device.sign(&[&grant]))
        } else {
            json!({"elicitationId": id, "choiceId": "always_exact", "clientFeatures": []})
        };
        let mut shown = Vec::new();
        for _ in 0..2 {
            shown.push(c.answer(answer.clone()).await["elicitation"].clone());
        }
        for features in [features(), json!(["option-presence"])] {
            shown.push(c.card(&id, features.clone()).await);
            let late = json!({"elicitationId": id, "choiceId": "decline",
                "clientFeatures": features});
            let conflict = c.answer(late).await;
            assert_eq!(conflict["code"], "conflict");
            shown.push(conflict["elicitation"].clone());
        }
        for card in shown {
            assert_eq!(card["options"][1]["label"], label, "{card}");
            assert!(card.get("grant_containers").is_none());
        }
        let history = ok(&c.f.handler, &c.phone, "consent.history", json!({})).await;
        assert_eq!(history["entries"][0]["choice"]["label"], label);
    }
}

#[tokio::test]
async fn an_app_with_the_feature_must_sign_what_it_takes() {
    let c = Cards::open().await;
    let id = c.file(always()).await;
    let message = c
        .refused(c.params(&id, "always_exact", None, json!({})))
        .await;
    assert!(message.contains("grantSignatures"), "{message}");
    let install = c.file(install()).await;
    let ticks = json!({"gmail": ["cedar"], "chat": []});
    c.refused(c.params(&install, "install", Some(&ticks), json!({})))
        .await;
    let nobody = json!({"gmail": [], "chat": ["birch"]});
    let answer = c.params(&install, "install", Some(&nobody), json!({}));
    assert_eq!(c.answer(answer).await["ok"], true);
    assert!(c
        .read_back(&install)
        .await
        .get("grant_containers")
        .is_none());
}

#[tokio::test]
async fn an_app_without_the_feature_must_not_sign() {
    let c = Cards::open().await;
    let id = c.file(always()).await;
    let grant = c.card(&id, features()).await["options"][1]["grant"].clone();
    let mut params = c.params(&id, "always_exact", None, c.device.sign(&[&grant]));
    params["clientFeatures"] = json!(["option-presence"]);
    assert_eq!(
        c.refused(params).await,
        "grantSignatures requires clientFeatures option-grant"
    );
    let install = c.file(install()).await;
    let ticks = json!({"gmail": ["cedar"], "chat": ["cedar"]});
    let picked = c.picked(&install, &ticks).await;
    let grants: Vec<_> = picked["grants"].as_array().unwrap().iter().collect();
    let mut params = c.params(&install, "install", Some(&ticks), c.device.sign(&grants));
    params.as_object_mut().unwrap().remove("clientFeatures");
    assert_eq!(
        c.refused(params).await,
        "grantListSignature requires clientFeatures option-grant"
    );
}

#[tokio::test]
async fn a_signature_for_something_that_was_not_taken_is_refused() {
    let c = Cards::open().await;
    let id = c.file(always()).await;
    let grant = c.card(&id, features()).await["options"][1]["grant"].clone();
    let signed = c.device.sign(&[&grant]);
    for choice in ["send", "decline"] {
        assert_eq!(
            c.refused(c.params(&id, choice, None, signed.clone())).await,
            "grantSignatures requires a choice with a permission to sign"
        );
    }
    let install = c.file(install()).await;
    let marble = json!({"gmail": [], "chat": ["marble"]});
    let picked = c.picked(&install, &marble).await;
    let signed = c.device.sign(&[&picked["grants"][0]]);
    let cedar = json!({"gmail": [], "chat": ["cedar"]});
    assert_eq!(
        c.refused(c.params(&install, "install", Some(&cedar), signed.clone()))
            .await,
        "grantSignatures[0].grant_id names no grant entry on this card"
    );
    let nobody = json!({"gmail": [], "chat": []});
    c.refused(c.params(&install, "install", Some(&nobody), signed))
        .await;
}

#[tokio::test]
async fn a_changed_tick_needs_a_new_signature() {
    let c = Cards::open().await;
    let id = c.file(install()).await;
    let ticks = json!({"gmail": ["cedar", "marble"], "chat": ["cedar"]});
    let picked = c.picked(&id, &ticks).await;
    let grants: Vec<_> = picked["grants"].as_array().unwrap().iter().collect();
    let signed = c.device.sign(&grants);
    for changed in [
        json!({"gmail": ["cedar"], "chat": ["cedar"]}),
        json!({"gmail": ["cedar", "marble", "birch"], "chat": ["cedar"]}),
        json!({"gmail": ["cedar", "marble"], "chat": ["marble"]}),
        json!({"gmail": ["cedar", "marble"], "chat": ["cedar", "marble"]}),
    ] {
        let message = c
            .refused(c.params(&id, "install", Some(&changed), signed.clone()))
            .await;
        assert_eq!(
            message,
            "grantListSignature.digests must hold the digest of every record on this card"
        );
    }
    // The order of the ticks changes nothing.
    let same = json!({"chat": ["cedar"], "gmail": ["marble", "cedar"]});
    let answer = c.params(&id, "install", Some(&same), signed);
    assert_eq!(c.answer(answer).await["ok"], true);
    assert_eq!(c.outbox(), queued(&[2, 3]));
    let read = c.read_back(&id).await;
    let containers = read["grant_containers"].as_array().unwrap();
    for (container, grant) in containers.iter().zip(&grants) {
        assert_eq!(container["section"], grant["section"]);
        check_container(container, grant, &c.device);
    }
    assert_eq!(containers.len(), 2);
}

#[tokio::test]
async fn an_answer_is_served_with_all_of_its_permissions_or_not_at_all() {
    let c = Cards::open().await;
    let id = c.file(install()).await;
    let ticks = json!({"gmail": ["cedar"], "chat": ["cedar"]});
    let picked = c.picked(&id, &ticks).await;
    let grants: Vec<_> = picked["grants"].as_array().unwrap().iter().collect();
    let answer = c.params(&id, "install", Some(&ticks), c.device.sign(&grants));
    assert_eq!(c.answer(answer).await["ok"], true);
    let before = c.read_back(&id).await;
    assert_eq!(before["grant_containers"].as_array().unwrap().len(), 2);
    // Until 0.86, signing an expired permission again cleared the card id of its row.
    for cleared in 1..=2 {
        let sql = "UPDATE grant_card_outbox SET elicitation_id='', answered_sha256=NULL \
                   WHERE grant_id=(SELECT min(grant_id) FROM grant_card_outbox WHERE elicitation_id<>'')";
        assert_eq!(c.f.db().execute(sql, []).unwrap(), 1);
        assert_eq!(c.read_back(&id).await, before, "{cleared} cleared");
    }
    let lost = "DELETE FROM grant_card_outbox \
                WHERE grant_id=(SELECT max(grant_id) FROM grant_card_outbox)";
    assert_eq!(c.f.db().execute(lost, []).unwrap(), 1);
    let feed = c.requester("consent.answers", json!({"since": 0})).await;
    assert_eq!(
        feed["records"],
        json!([{"elicitation_id": id, "state": "expired", "settled_at": NOW}])
    );
    let read = json!({"elicitation_id": id});
    c.f.unchanged_error(&carrier(), "consent.get", read, "elicitation_store_error")
        .await;
}

#[tokio::test]
async fn an_app_still_says_all_computers_after_the_permission_was_signed_again_in_0_86() {
    let c = Cards::open().await;
    let id = c.file(always()).await;
    let grant = c.card(&id, features()).await["options"][1]["grant"].clone();
    let answer = c.params(&id, "always_exact", None, c.device.sign(&[&grant]));
    assert_eq!(c.answer(answer).await["ok"], true);
    let label = "Always allow emails to anna@example.com";
    let read = || async { c.card(&id, features()).await["options"][1]["label"].clone() };
    assert_eq!(read().await, label);
    let cleared = "UPDATE grant_card_outbox SET elicitation_id='', answered_sha256=NULL";
    assert_eq!(c.f.db().execute(cleared, []).unwrap(), 1);
    assert_eq!(read().await, label);
}

#[tokio::test]
async fn one_signature_over_what_was_ticked_before_is_refused() {
    let c = Cards::open().await;
    let id = c.file(install()).await;
    let before = c
        .picked(&id, &json!({"gmail": ["cedar"], "chat": []}))
        .await;
    let signed = c.device.sign(&[&before["grants"][0]]);
    let ticks = json!({"gmail": ["marble"], "chat": []});
    let changed = c.params(&id, "install", Some(&ticks), signed.clone());

    c.service.know(json!([c.device.known()]));
    let message = c.refused(changed.clone()).await;
    assert!(message.contains("something else"), "{message}");
    assert!(c.outbox().is_empty());

    // With what is ticked now, the same card is still answered.
    let now = c.picked(&id, &ticks).await;
    let signed = c.device.sign(&[&now["grants"][0]]);
    let answer = c.params(&id, "install", Some(&ticks), signed);
    assert_eq!(c.answer(answer).await["ok"], true);
    assert_eq!(c.outbox().len(), 1);
}

#[tokio::test]
async fn a_signature_that_nobody_can_check_counts() {
    // Connected Devices doesn't know the device yet, or doesn't answer at all. The
    // issuer checks the signature anyway, once it has the key.
    for known in [Some(json!([])), None] {
        let c = Cards::open().await;
        let id = c.file(always()).await;
        let grant = c.card(&id, features()).await["options"][1]["grant"].clone();
        if let Some(known) = known {
            c.service.know(known);
        }
        let answer = c.params(&id, "always_exact", None, c.device.sign(&[&grant]));
        let answer = c.answer(answer).await;
        assert_eq!(answer["ok"], true);
        assert!(answer["elicitation"].get("presence").is_none());
        assert_eq!(c.outbox(), queued(&[1]));
    }
}

#[tokio::test]
async fn a_declined_card_queues_nothing() {
    let c = Cards::open().await;
    for card in [always(), install()] {
        let id = c.file(card).await;
        let answer = c.answer(c.params(&id, "decline", None, json!({}))).await;
        assert_eq!(answer["ok"], true);
        assert!(c.read_back(&id).await.get("grant_containers").is_none());
    }
    assert!(c.outbox().is_empty());
}

#[tokio::test]
async fn filing_again_with_new_ids_and_times_keeps_the_open_card() {
    let c = Cards::open().await;
    let card = |id: u8, now: i64, name: &str| {
        let mut grant = Permission::new(id, "plexus", now).filed();
        grant["subject_names"] = json!({PACKAGE: name});
        let mut gmail = section("gmail", id + 1, "plexus", now);
        gmail["grant"]["subject_names"] = json!({PACKAGE: name});
        let mut card = install_card(vec![gmail]);
        card["options"][0]["local_label"] = json!("Install on this computer");
        card["options"][0]["grant"] = grant;
        card["dedup_key"] = json!("install:gmail");
        card
    };
    let id = c.file(card(1, NOW, "Gmail")).await;
    let first = c.card(&id, features()).await;
    assert_eq!(first["expiresAtMs"], NOW + input::DELIVERY_MS);
    c.f.clock.set(NOW + 5_000);
    assert_eq!(c.file(card(11, NOW + 5_000, "Google Mail")).await, id);
    let again = c.card(&id, features()).await;
    assert_eq!(
        again["expiresAtMs"], first["expiresAtMs"],
        "the first records' deadline"
    );
    let (old, new) = (&first["options"][0]["grant"], &again["options"][0]["grant"]);
    assert_eq!(new["record_b64url"], old["record_b64url"]);
    assert_eq!(new["payload_b64url"], old["payload_b64url"]);
    assert_eq!(new["card"]["rows"][0]["subject"]["name"], "Google Mail");
    let picked = c.picked(&id, &json!({"gmail": ["cedar"]})).await;
    assert_eq!(picked["grants"][0]["grant_id"], grant_id(2));
    assert_eq!(
        picked["grants"][0]["card"]["rows"][0]["subject"]["name"],
        "Google Mail"
    );
    // What was signed for the first filing still counts, and the filer gets it.
    let ticks = json!({"gmail": ["cedar"]});
    let signed = c.device.sign(&[old, &picked["grants"][0]]);
    let answer = c.params(&id, "install", Some(&ticks), signed);
    assert_eq!(c.answer(answer).await["ok"], true);
    assert_eq!(c.outbox(), queued(&[1, 2]));
}

#[tokio::test]
async fn filing_again_with_another_permission_replaces_the_card() {
    let c = Cards::open().await;
    let keyed = |mut card: Value| {
        card["dedup_key"] = json!("key");
        card
    };
    let mut last = c.file(keyed(always())).await;
    let mut replacing = Permission::new(2, "plexus", NOW);
    replacing.replaces = vec![grant_id(9)];
    let mut ending = Permission::new(3, "plexus", NOW);
    ending.expires_at_ms = Some(NOW + 9_000);
    for card in [
        email_card(replacing.filed()),
        email_card(ending.filed()),
        install(),
        {
            let mut card = install();
            card["picks_digest"] = json!("picks-2");
            card["card_picks"]["sections"][0]["grant"]["records"][0]["holders"]
                .as_object_mut()
                .unwrap()
                .remove("birch");
            card
        },
    ] {
        let id = c.file(keyed(card)).await;
        assert_ne!(id, last);
        assert_eq!(c.card(&last, features()).await["state"], "withdrawn");
        last = id;
    }
}

#[tokio::test]
async fn a_permission_waits_on_one_card_and_is_sent_once() {
    let c = Cards::open().await;
    let id = c.file(always()).await;
    assert_eq!(
        c.file(always()).await,
        id,
        "the same filing gets its card back"
    );
    let mut other = always();
    other["title"] = json!("Another card");
    let conflict = "elicitation_request_conflict";
    let message =
        c.f.unchanged_error(&carrier(), "consent.request", other.clone(), conflict)
            .await;
    assert!(message.contains("already waits"), "{message}");
    let mut section = section("gmail", 1, "plexus", NOW);
    section["grant"]["records"][0]["grant_id"] = json!(grant_id(1));
    let message =
        c.f.unchanged_error(
            &carrier(),
            "consent.request",
            install_card(vec![section]),
            conflict,
        )
        .await;
    assert!(message.contains("already waits"), "{message}");
    let grant = c.card(&id, features()).await["options"][1]["grant"].clone();
    c.answer(c.params(&id, "always_exact", None, c.device.sign(&[&grant])))
        .await;
    let message =
        c.f.unchanged_error(&carrier(), "consent.request", other, conflict)
            .await;
    assert!(message.contains("already approved"), "{message}");
}

#[tokio::test]
async fn times_are_checked_when_filing_and_when_signing() {
    let c = Cards::open().await;
    let mut late = always();
    late["expires_in_ms"] = json!(input::DELIVERY_MS + 1);
    assert_eq!(
        c.refuse(&carrier(), late).await,
        "elicitation_invalid_request: expires_in_ms: card expiry exceeds options[1].grant.record_b64url.deliver_until_ms"
    );
    let mut ending = Permission::new(1, "plexus", NOW - 10);
    ending.expires_at_ms = Some(NOW);
    assert_eq!(
        c.refuse(&carrier(), email_card(ending.filed())).await,
        "elicitation_invalid_request: options[1].grant.payload_b64url.expires_at_ms: has passed"
    );
    let mut ending = Permission::new(1, "plexus", NOW);
    ending.expires_at_ms = Some(NOW + 100);
    let id = c.file(email_card(ending.filed())).await;
    let grant = c.card(&id, features()).await["options"][1]["grant"].clone();
    c.f.clock.set(NOW + 100);
    let params = c.params(&id, "always_exact", None, c.device.sign(&[&grant]));
    c.f.unchanged_error(&c.phone, "consent.answer", params, "elicitation_expired")
        .await;
    assert_eq!(
        c.answer(c.params(&id, "send", None, json!({}))).await["ok"],
        true
    );
}

#[tokio::test]
async fn a_signature_takes_the_place_of_the_check_only_if_it_verifies() {
    let c = Cards::open().await;
    let mut card = install();
    card["require_presence"] = json!(true);
    let id = c.file(card).await;
    let ticks = json!({"gmail": ["cedar"], "chat": ["cedar"]});
    let picked = c.picked(&id, &ticks).await;
    let grants: Vec<_> = picked["grants"].as_array().unwrap().iter().collect();
    let params = c.params(&id, "install", Some(&ticks), c.device.sign(&grants));

    // Connected Devices can't answer: nothing is stored, and the same answer works
    // later.
    c.f.unchanged_error(
        &c.phone,
        "consent.answer",
        params.clone(),
        "consent_unavailable",
    )
    .await;
    let mut removed = c.device.known();
    removed["removed_after"] = json!(NOW + 1);
    let mut unpaired = c.device.known();
    unpaired["registered_at_ms"] = json!(0);
    unpaired["removed_after"] = json!(1);
    let mut wrong = params.clone();
    wrong["grantListSignature"]["signature_b64url"] = json!(c.device.signature(b"something else"));
    let known = c.device.known();
    for (devices, params) in [
        (json!([]), &params),
        (json!([removed]), &params),
        (json!([unpaired]), &params),
        (json!([known]), &wrong),
    ] {
        c.service.know(devices);
        for user_presence in [None, Some("verified")] {
            let mut params = params.clone();
            if let Some(value) = user_presence {
                params["userPresence"] = json!(value);
            }
            let refused = c.answer(params).await;
            assert_eq!(refused["ok"], false);
            assert_eq!(refused["code"], "elicitation_presence_required");
            assert_eq!(refused["elicitation"]["state"], "pending");
            assert!(c.outbox().is_empty());
        }
    }
    assert_eq!(
        c.answer(params).await["elicitation"]["presence"],
        "verified"
    );
    assert_eq!(c.read_back(&id).await["presence"], "verified");
    assert_eq!(c.outbox(), queued(&[2, 3]));
}

/// The person removed the phone and paired it again between the times of two permissions.
/// Its signature counts for the later one only, so it can't take the place of the check
/// for the card, whichever of them comes first.
#[tokio::test]
async fn a_signature_must_verify_for_every_permission_of_the_answer() {
    for issued_at in [[NOW - 10, NOW], [NOW, NOW - 10]] {
        let c = Cards::open().await;
        let mut card = install_card(vec![
            section("gmail", 2, "plexus", issued_at[0]),
            section("chat", 3, "plexus", issued_at[1]),
        ]);
        card["require_presence"] = json!(true);
        let id = c.file(card).await;
        let ticks = json!({"gmail": ["cedar"], "chat": ["cedar"]});
        let picked = c.picked(&id, &ticks).await;
        let grants: Vec<_> = picked["grants"].as_array().unwrap().iter().collect();
        let params = c.params(&id, "install", Some(&ticks), c.device.sign(&grants));

        let mut paired_again = c.device.known();
        paired_again["removed_after"] = json!(NOW - 5);
        paired_again["registered_at_ms"] = json!(NOW - 4);
        c.service.know(json!([paired_again]));
        let refused = c.answer(params.clone()).await;
        assert_eq!(
            refused["code"], "elicitation_presence_required",
            "{refused}"
        );
        assert!(c.outbox().is_empty());

        c.service.know(json!([c.device.known()]));
        assert_eq!(c.answer(params).await["ok"], true);
    }
}

#[tokio::test]
async fn a_verified_build_claim_does_not_stand_in_for_a_wrong_signature() {
    let c = Cards::open().await;
    c.service.know(json!([c.device.known()]));
    let mut card = always();
    card["options"][1]["require_presence"] = json!(true);
    let id = c.file(card).await;
    let grant = c.card(&id, features()).await["options"][1]["grant"].clone();
    let mut params = c.params(&id, "always_exact", None, Device::new(8).sign(&[&grant]));
    params["userPresence"] = json!("verified");
    let production = Stamp {
        production_peer_build: true,
        ..c.phone.clone()
    };
    let refused = ok(&c.f.handler, &production, "consent.answer", params).await;
    assert_eq!(refused["code"], "elicitation_presence_required");
    // Without a signature this phone's own check counts, as for every card.
    let local = json!({"elicitationId": id, "choiceId": "always_exact",
        "clientFeatures": ["option-presence"], "userPresence": "verified"});
    let answer = ok(&c.f.handler, &production, "consent.answer", local).await;
    assert_eq!(answer["elicitation"]["presence"], "verified");
    assert!(c.outbox().is_empty());
}

#[tokio::test]
async fn a_question_what_would_be_signed_refuses_like_an_answer() {
    let c = Cards::open().await;
    let id = c.file(install()).await;
    let ask = |change: &dyn Fn(&mut Value)| {
        let mut params = json!({"elicitationId": id, "picksDigest": "picks-1",
            "selections": {"gmail": ["birch", "cedar"], "chat": []}, "clientFeatures": features()});
        change(&mut params);
        params
    };
    let method = "consent.picked_grants";
    let picked = ok(&c.f.handler, &c.phone, method, ask(&|_| {})).await;
    assert_eq!(picked["picksDigest"], "picks-1");
    assert_eq!(picked["grants"].as_array().unwrap().len(), 1);
    let grant = &picked["grants"][0];
    assert_eq!(grant["section"], "gmail");
    assert_eq!(grant["grant_id"], grant_id(2));
    assert_eq!(grant["signing"], "check");
    assert_eq!(grant["card"]["rows"].as_array().unwrap().len(), 2);
    let nobody = ask(&|p| p["selections"]["gmail"] = json!([]));
    assert_eq!(
        ok(&c.f.handler, &c.phone, method, nobody).await["grants"],
        json!([])
    );
    for (change, code) in [
        (
            &(|p: &mut Value| p["picksDigest"] = json!("picks-0")) as &dyn Fn(&mut Value),
            "elicitation_card_changed",
        ),
        (
            &|p| p["selections"]["gmail"] = json!(["oak"]),
            "elicitation_pick_invalid",
        ),
        (
            &|p| {
                p.as_object_mut().unwrap().remove("selections");
            },
            "elicitation_invalid_choice",
        ),
    ] {
        let params = ask(change);
        let refused = ok(&c.f.handler, &c.phone, method, params.clone()).await;
        assert_eq!(
            (&refused["ok"], &refused["code"]),
            (&json!(false), &json!(code))
        );
        let mut answer = params;
        answer["choiceId"] = json!("install");
        assert_eq!(c.answer(answer).await, refused, "the answer refuses alike");
    }
    for (stamp, change, code) in [
        (
            &c.phone,
            &(|p: &mut Value| p["clientFeatures"] = json!([])) as &dyn Fn(&mut Value),
            "elicitation_option_grant_required",
        ),
        (
            &c.phone,
            &|p| p["choiceId"] = json!("install"),
            "elicitation_invalid_request",
        ),
        (
            &c.phone,
            &|p| p["elicitationId"] = json!("el_99"),
            "elicitation_not_found",
        ),
        (&carrier(), &|_| {}, "elicitation_operator_required"),
    ] {
        c.f.unchanged_error(stamp, method, ask(change), code).await;
    }
    c.answer(c.params(&id, "decline", None, json!({}))).await;
    c.f.unchanged_error(&c.phone, method, ask(&|_| {}), "elicitation_not_pending")
        .await;
}
