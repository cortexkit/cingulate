//! Served samples for signed permissions on ordinary cards: behind an option and
//! behind the ticks of a section, filed and answered through the real handler.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use cingulate_grant::Decision;
use ck_cingulate::{
    Handler, PermissionsCallError, PermissionsCatalog, PermissionsRuntime, ResolvedAgent, Resolver,
};
use cortexkit_fleet_records::{
    encode_container, signing_input, verify, verify_tapped, Context, DeviceKey, KeyBook, Kind,
    Record, Signer,
};
use serde_json::{json, Value};
use subc_client_rs::{
    config::{ConfigStatus, ConfigView, Layer},
    test_support::ModuleHarness,
    HandlerOutcome, ModuleHandler, RouteBindRequest, RouteHandle,
};
use subc_protocol::FrameType;

use crate::{
    list_signature::{self, decode, encode, Device},
    option_grant_input::{
        agent, email_card, grant_id, holder, install_card, row, section, Permission, LAPTOP,
        PACKAGE, STUDIO,
    },
    support::{answer_routes, owner, stamp, Fixture, NOW},
};

pub const CORPUS: &str = "option-grant-v1";
const WITHOUT_SIGNING: &str = "option-presence";
type Route = (&'static str, fn() -> RouteBindRequest);
const ROUTES: [Route; 3] = [
    ("phone", answer_routes::phone_bind),
    ("paired-desktop", answer_routes::paired_bind),
    ("local-desktop", answer_routes::local_bind),
];

fn features() -> Value {
    json!([WITHOUT_SIGNING, "option-grant"])
}

struct Names;

#[async_trait]
impl Resolver for Names {
    async fn resolve(&self, agent: &str) -> Result<Option<ResolvedAgent>, String> {
        let name = match agent {
            "agent-cedar" => "Cedar",
            "agent-marble" => "Marble",
            "agent-birch" => "Birch",
            _ => return Ok(None),
        };
        Ok(Some(ResolvedAgent {
            name: Some(name.into()),
            retired: false,
        }))
    }
}

/// Connected Devices with two computers, and a key book that can be missing.
#[derive(Default)]
struct ConnectedDevices {
    key_book: Mutex<Option<Value>>,
}

#[async_trait]
impl PermissionsRuntime for ConnectedDevices {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        let modules: Vec<_> = ["callosum", "plexus"]
            .map(|module| {
                json!({"module_id":module,"roles":[],"control_ops":[],"capabilities":
                    {"provides":["signature-list/v1"],"requires":[],"must_never_reach":[]}})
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
        _: Value,
    ) -> Result<Value, PermissionsCallError> {
        match (module, method) {
            ("callosum", "callosum.computers_read") => Ok(json!({
                "self":{"machine_id":STUDIO,"fingerprint":"78".repeat(32),"name":"Studio"},
                "computers":[{"machine_id":LAPTOP,"fingerprint":"90".repeat(32),"name":"Laptop"}]
            })),
            ("callosum", "callosum.fleet_keybook_read") => self
                .key_book
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| PermissionsCallError::Refused("not_admitted".into())),
            other => panic!("unexpected call {other:?}"),
        }
    }
}

/// One card on one route. The real handler answers it, connected to the test daemon of
/// the client library.
struct Scene {
    route: &'static str,
    handler: Handler,
    devices: Arc<ConnectedDevices>,
    daemon: ModuleHarness,
    handle: RouteHandle,
    device: Device,
    _fixture: Fixture,
}

fn exchange(route: &str, method: &str, params: Value, reply: Value) -> Value {
    json!({"route": route, "method": method, "params": params, "reply": reply})
}

fn result(case: &Value) -> &Value {
    case["reply"]
        .get("result")
        .unwrap_or_else(|| panic!("{case}"))
}

fn refusal_code(case: &Value) -> &Value {
    match case["reply"].get("error") {
        Some(error) => &error["code"],
        None => &result(case)["code"],
    }
}

impl Scene {
    async fn new((route, bind): Route) -> Self {
        let fixture = Fixture::open_with_resolver(
            Some("m1"),
            cingulate_store::CHANGE_LOG_ROWS,
            Arc::new(Names),
        )
        .await;
        let handler = fixture.handler.clone();
        let served = handler.clone();
        // It has no answer ready, so a question to the person fails the run.
        let mut daemon = ModuleHarness::start(|_| served, []).await;
        let handle = daemon.bind_route(bind()).await;
        let devices = Arc::new(ConnectedDevices::default());
        handler.set_permissions_runtime(devices.clone());
        Self {
            route,
            handler,
            devices,
            daemon,
            handle,
            device: Device::p256(7),
            _fixture: fixture,
        }
    }

    async fn app(&mut self, method: &str, params: Value) -> Value {
        let request = serde_json::to_vec(&json!({"method": method, "params": params})).unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(5), async {
            let corr = self.daemon.send_request(self.handle, request).await;
            self.daemon.read_reply(self.handle, corr).await
        })
        .await
        .unwrap_or_else(|_| panic!("{method}: module did not reply"));
        let body: Value = serde_json::from_slice(&reply.body).unwrap();
        let reply = if reply.header.ty == FrameType::Response {
            body
        } else {
            json!({"error": crate::support::historical_refusal(body)})
        };
        exchange(self.route, method, params, reply)
    }

    async fn read(&mut self, id: &Value, features: Value) -> Value {
        let params = json!({"elicitationId": id, "clientFeatures": features});
        self.app("consent.get", params).await
    }

    async fn picked(&mut self, id: &Value, selections: &Value) -> Value {
        let params = json!({"elicitationId": id, "picksDigest": "picks-1",
            "selections": selections, "clientFeatures": features()});
        self.app("consent.picked_grants", params).await
    }

    async fn filer(&self, method: &str, params: Value) -> Value {
        module(&self.handler, "requester", &owner(), method, params).await
    }

    async fn file(&self, card: Value) -> (Value, Value) {
        let filed = self.filer("consent.request", card).await;
        let id = result(&filed)["elicitation_id"].clone();
        (filed, id)
    }

    async fn read_back(&self, id: &Value) -> Value {
        self.filer("consent.get", json!({"elicitation_id": id}))
            .await
    }

    /// End the scene. Nobody may have been asked for a check.
    async fn end(mut self) {
        assert_eq!(self.daemon.confirm_requests().count(), 0);
        self.daemon.shutdown().await;
    }
}

async fn module(
    handler: &Handler,
    name: &str,
    caller: &ck_cingulate::Stamp,
    method: &str,
    params: Value,
) -> Value {
    let request = serde_json::to_vec(&json!({"method": method, "params": params})).unwrap();
    let reply = match handler.handle_stamped(caller, &request).await {
        HandlerOutcome::Response(bytes) => serde_json::from_slice(&bytes).unwrap(),
        // Keep only the code and message in these samples; the frame can also have a detail.
        HandlerOutcome::Error { code, message }
        | HandlerOutcome::ErrorWithDetail { code, message, .. } => {
            json!({"error": {"code": code, "message": message}})
        }
        other => panic!("{method}: unexpected outcome {other:?}"),
    };
    exchange(name, method, params, reply)
}

fn choose(id: &Value, choice: &str, features: Value) -> Value {
    json!({"elicitationId": id, "choiceId": choice, "clientFeatures": features})
}

fn with_picks(mut params: Value, selections: &Value) -> Value {
    params["picksDigest"] = json!("picks-1");
    params["selections"] = selections.clone();
    params
}

/// Sign what an answer takes, and say what was signed.
fn sign(device: &Device, params: &mut Value, grants: &[&Value]) -> Value {
    if let [grant] = grants {
        let record = Record::decode(&decode(&grant["record_b64url"])).unwrap();
        let Record::Grant(facts) = &record else {
            panic!("a grant record")
        };
        let text = signing_input(&record, &device.signer());
        let signature = encode(&device.sign(&text));
        params["grantSignatures"] = json!([{"grant_id": facts.id,
            "signer": device.fingerprint, "signature_b64url": signature}]);
        return json!({"form": "grantSignatures", "text_b64url": encode(&text),
            "public_key_b64url": encode(&device.public_key())});
    }
    let digests: Vec<_> = grants
        .iter()
        .map(|grant| list_signature::record_digest(grant))
        .collect();
    params["grantListSignature"] = device.sign_list(&digests);
    let text = cortexkit_fleet_records::list_signing_input(&digests, &device.signer()).unwrap();
    json!({"form": "grantListSignature", "text_b64url": encode(&text),
        "public_key_b64url": encode(&device.public_key())})
}

/// Check the containers as the module does that enforces the permissions.
fn check_containers(read: &Value, grants: &[&Value], device: &Device) {
    let containers = result(read)["grant_containers"].as_array().unwrap();
    assert_eq!(containers.len(), grants.len());
    for (container, grant) in containers.iter().zip(grants) {
        let bytes = decode(&container["container_b64url"]);
        let verified = verify(
            &bytes,
            &Context {
                expected_kinds: &[Kind::Grant],
                fleet_id: &"12".repeat(16),
                machine_id: STUDIO,
                now_ms: NOW as u64,
                keys: device,
                first_apply: true,
            },
        )
        .unwrap();
        let record = Record::decode(&decode(&grant["record_b64url"])).unwrap();
        assert_eq!(verified.record, record);
        assert_eq!(verified.payload, Some(decode(&grant["payload_b64url"])));
        assert_eq!(container.get("section"), grant.get("section"));
    }
}

fn named(mut grant: Value) -> Value {
    grant["subject_names"] = json!({PACKAGE: "Gmail"});
    grant
}

fn permission(id: u8) -> Permission {
    Permission::new(id, "plexus", NOW)
}

/// Approve an option with its permission, from filing to what the filer reads.
async fn signed_option(route: Route, card: Value) -> Value {
    let mut scene = Scene::new(route).await;
    let (filed, id) = scene.file(card).await;
    let get = scene.read(&id, features()).await;
    let grant = result(&get)["options"][1]["grant"].clone();
    assert_eq!(grant["card"]["rows"][0]["subject"]["name_source"], "guard");
    let mut params = choose(&id, "always_exact", features());
    let signed = sign(&scene.device, &mut params, &[&grant]);
    let answer = scene.app("consent.answer", params).await;
    assert_eq!(result(&answer)["ok"], true, "{answer}");
    assert!(result(&answer)["elicitation"].get("presence").is_none());
    let read_back = scene.read_back(&id).await;
    check_containers(&read_back, &[&grant], &scene.device);
    scene.end().await;
    json!({"file": filed, "get": get, "signed": signed, "answer": answer,
        "requester_get": read_back})
}

async fn option(route: Route) -> Value {
    let mut scene = Scene::new(route).await;
    let (filed, id) = scene.file(email_card(named(permission(1).filed()))).await;
    let list = |features: Value| json!({"clientFeatures": features});
    let new_list = scene.app("consent.list_pending", list(features())).await;
    let get = scene.read(&id, features()).await;
    assert_eq!(result(&new_list)["records"], json!([result(&get)]));
    let old = json!([WITHOUT_SIGNING]);
    let old_list = scene.app("consent.list_pending", list(old.clone())).await;
    let old_get = scene.read(&id, old.clone()).await;
    assert_ne!(result(&new_list)["revision"], result(&old_list)["revision"]);
    assert!(!old_get.to_string().contains("record_b64url"));

    let grant = result(&get)["options"][1]["grant"].clone();
    let mut params = choose(&id, "always_exact", features());
    let unsigned = scene.app("consent.answer", params.clone()).await;
    assert_eq!(refusal_code(&unsigned), "elicitation_invalid_answer");
    let signed = sign(&scene.device, &mut params, &[&grant]);
    let mut other_app = params.clone();
    other_app["clientFeatures"] = old.clone();
    let not_declared = scene.app("consent.answer", other_app).await;
    assert_eq!(refusal_code(&not_declared), "elicitation_invalid_answer");
    let mut other_choice = params.clone();
    other_choice["choiceId"] = json!("send");
    let not_taken = scene.app("consent.answer", other_choice).await;
    assert_eq!(refusal_code(&not_taken), "elicitation_invalid_answer");

    let answer = scene.app("consent.answer", params.clone()).await;
    assert_eq!(result(&answer)["alreadyAnswered"], false);
    let again = scene.app("consent.answer", params.clone()).await;
    assert_eq!(result(&again)["alreadyAnswered"], true);
    sign(&Device::p256(8), &mut params, &[&grant]);
    let other_signature = scene.app("consent.answer", params).await;
    assert_eq!(refusal_code(&other_signature), "conflict");
    let read_back = scene.read_back(&id).await;
    check_containers(&read_back, &[&grant], &scene.device);
    let awaited = scene
        .filer(
            "consent.await",
            json!({"elicitation_id": id, "timeout_ms": 0}),
        )
        .await;
    let answers = scene.filer("consent.answers", json!({"since": 0})).await;
    scene.end().await;
    json!({
        "file": filed, "list": new_list, "get": get,
        "old_reader_list": old_list, "old_reader_get": old_get,
        "answer_without_signature_refused": unsigned,
        "old_reader_signature_refused": not_declared,
        "signature_for_another_choice_refused": not_taken,
        "signed": signed, "answer": answer, "same_answer_again": again,
        "other_signature_conflict": other_signature,
        "requester_get": read_back, "requester_await": awaited, "requester_answers": answers,
    })
}

/// The same card where nothing is signed: an app without the feature, and one
/// that declines.
async fn unsigned_option(route: Route, choice: &str, features: Value) -> Value {
    let mut scene = Scene::new(route).await;
    let (filed, id) = scene.file(email_card(named(permission(1).filed()))).await;
    let get = scene.read(&id, features.clone()).await;
    let answer = scene
        .app("consent.answer", choose(&id, choice, features))
        .await;
    assert_eq!(result(&answer)["ok"], true, "{answer}");
    let read_back = scene.read_back(&id).await;
    assert!(result(&read_back).get("grant_containers").is_none());
    scene.end().await;
    json!({"file": filed, "get": get, "answer": answer, "requester_get": read_back})
}

fn two_sites() -> Value {
    let mut permission = permission(1);
    permission.rows = vec![
        row(agent("cedar"), "@example/site-a", "read"),
        row(agent("cedar"), "@example/site-b", "read"),
    ];
    let mut grant = permission.filed();
    grant["subject_names"] =
        json!({"@example/site-a": "example.com", "@example/site-b": "example.org"});
    let mut card = email_card(grant);
    card["title"] = json!("Read two websites");
    card["prompt"] = json!("Cedar wants to read example.com and example.org.");
    card["options"][1]["label"] = json!("Always allow on example.com and example.org");
    card["options"][1]["local_label"] =
        json!("Always allow on example.com and example.org on this computer");
    card
}

fn replacing() -> Value {
    let mut permission = permission(2);
    permission.replaces = vec![grant_id(1)];
    email_card(named(permission.filed()))
}

/// An option that asks for "Verify it's you": the signature stands for the check.
async fn option_with_check(route: Route) -> Value {
    let mut scene = Scene::new(route).await;
    let mut card = email_card(named(permission(1).filed()));
    card["options"][1]["require_presence"] = json!(true);
    let (filed, id) = scene.file(card).await;
    let get = scene.read(&id, features()).await;
    let grant = result(&get)["options"][1]["grant"].clone();
    let mut params = choose(&id, "always_exact", features());
    let signed = sign(&scene.device, &mut params, &[&grant]);
    let unavailable = scene.app("consent.answer", params.clone()).await;
    assert_eq!(refusal_code(&unavailable), "consent_unavailable");
    let known = json!({"devices": [{"fingerprint": scene.device.fingerprint,
        "public_key_b64url": encode(&scene.device.public_key()), "registered_at_ms": 1}],
        "computers": []});
    *scene.devices.key_book.lock().unwrap() = Some(known.clone());
    let mut wrong = params.clone();
    wrong["grantSignatures"][0]["signature_b64url"] =
        json!(encode(&scene.device.sign(b"another text")));
    let wrong = scene.app("consent.answer", wrong).await;
    assert_eq!(refusal_code(&wrong), "elicitation_presence_required");
    let answer = scene.app("consent.answer", params).await;
    assert_eq!(result(&answer)["elicitation"]["presence"], "verified");
    let read_back = scene.read_back(&id).await;
    check_containers(&read_back, &[&grant], &scene.device);
    scene.end().await;
    json!({"file": filed, "get": get, "signed": signed, "key_book": known,
        "answer_without_key_book": unavailable, "answer_with_wrong_signature": wrong,
        "answer": answer, "requester_get": read_back})
}

fn gmail() -> Value {
    let mut section = section("gmail", 1, "plexus", NOW);
    section["label"] = json!("Which Fonsos may use Gmail?");
    section["grant"]["subject_names"] = json!({PACKAGE: "Gmail"});
    section
}

/// Answer a card with sections, from filing to what the filer reads.
async fn signed_sections(route: Route, card: Value, selections: Value) -> Value {
    let mut scene = Scene::new(route).await;
    let (filed, id) = scene.file(card).await;
    let get = scene.read(&id, features()).await;
    let old_get = scene.read(&id, json!([WITHOUT_SIGNING])).await;
    assert!(!old_get.to_string().contains("signsGrants"));
    let picked = scene.picked(&id, &selections).await;
    let grants: Vec<_> = result(&picked)["grants"]
        .as_array()
        .unwrap()
        .iter()
        .collect();
    let mut params = with_picks(choose(&id, "install", features()), &selections);
    let mut case = json!({"file": filed, "get": get, "old_reader_get": old_get,
        "picked_grants": picked});
    if !grants.is_empty() {
        case["signed"] = sign(&scene.device, &mut params, &grants);
    }
    let answer = scene.app("consent.answer", params).await;
    assert_eq!(result(&answer)["ok"], true, "{answer}");
    let read_back = scene.read_back(&id).await;
    if grants.is_empty() {
        assert!(result(&read_back).get("grant_containers").is_none());
    } else {
        check_containers(&read_back, &grants, &scene.device);
    }
    case["answer"] = answer;
    case["requester_get"] = read_back;
    scene.end().await;
    case
}

fn nine_sections() -> (Value, Value) {
    let keys = [
        "calendar", "chat", "contacts", "drive", "forms", "maps", "notes", "photos", "tasks",
    ];
    let sections = keys
        .iter()
        .zip(1..)
        .map(|(key, id)| section(key, id, "plexus", NOW))
        .collect();
    let selections = keys.iter().map(|key| (key.to_string(), json!(["cedar"])));
    (install_card(sections), Value::Object(selections.collect()))
}

/// The same is filed twice under one key, with new ids and times. The person had
/// the first card open and signs what it holds.
async fn filed_again(route: Route) -> Value {
    let mut scene = Scene::new(route).await;
    let card = |id: u8, later: i64, name: &str| {
        let mut grant = Permission::new(id, "plexus", NOW + later).filed();
        grant["subject_names"] = json!({PACKAGE: name});
        let mut card = email_card(grant);
        card["dedup_key"] = json!("gmail:cedar:anna");
        card
    };
    let (first, id) = scene.file(card(1, 0, "Mail")).await;
    let get = scene.read(&id, features()).await;
    let (second, same) = scene.file(card(2, 1_000, "Gmail")).await;
    assert_eq!(same, id);
    let get_again = scene.read(&id, features()).await;
    let grant = result(&get_again)["options"][1]["grant"].clone();
    assert_eq!(
        grant["record_b64url"],
        result(&get)["options"][1]["grant"]["record_b64url"]
    );
    let mut params = choose(&id, "always_exact", features());
    let signed = sign(&scene.device, &mut params, &[&grant]);
    let answer = scene.app("consent.answer", params).await;
    assert_eq!(result(&answer)["ok"], true, "{answer}");
    let read_back = scene.read_back(&id).await;
    assert_eq!(
        result(&read_back)["grant_containers"][0]["grant_id"],
        grant_id(1)
    );
    scene.end().await;
    json!({"file": first, "get": get, "file_again": second, "get_again": get_again,
        "signed": signed, "answer": answer, "requester_get": read_back})
}

/// What a tick that changed after signing, and a wrong question, are told.
async fn section_refusals(route: Route) -> Value {
    let mut scene = Scene::new(route).await;
    let mut chat = section("chat", 2, "plexus", NOW);
    chat["options"].as_array_mut().unwrap().pop();
    chat["max"] = json!(2);
    chat["grant"]["records"][0]["holders"]
        .as_object_mut()
        .unwrap()
        .remove("birch");
    let (filed, id) = scene.file(install_card(vec![gmail(), chat])).await;
    let ticks = json!({"gmail": ["cedar", "marble"], "chat": ["cedar"]});
    let picked = scene.picked(&id, &ticks).await;
    let grants: Vec<_> = result(&picked)["grants"]
        .as_array()
        .unwrap()
        .iter()
        .collect();
    let mut params = with_picks(choose(&id, "install", features()), &ticks);
    sign(&scene.device, &mut params, &grants);
    params["selections"] = json!({"gmail": ["cedar"], "chat": ["cedar"]});
    let changed = scene.app("consent.answer", params).await;
    assert_eq!(refusal_code(&changed), "elicitation_invalid_answer");
    let mut refusals = json!({"file": filed, "picked_grants": picked,
        "changed_tick_with_old_signature": changed});
    let ask = json!({"elicitationId": id, "picksDigest": "picks-1", "selections": ticks,
        "clientFeatures": features()});
    for (name, member, value, code) in [
        (
            "picked_grants_with_old_digest",
            "picksDigest",
            json!("picks-0"),
            "elicitation_card_changed",
        ),
        (
            "picked_grants_with_unknown_option",
            "selections",
            json!({"gmail": ["oak"], "chat": []}),
            "elicitation_pick_invalid",
        ),
        (
            "picked_grants_without_feature",
            "clientFeatures",
            json!([]),
            "elicitation_option_grant_required",
        ),
    ] {
        let mut params = ask.clone();
        params[member] = value;
        let refused = scene.app("consent.picked_grants", params).await;
        assert_eq!(refusal_code(&refused), code, "{name}");
        refusals[name] = refused;
    }
    scene.end().await;
    refusals
}

async fn on_route(route: Route) -> Value {
    let two = json!({"gmail": ["marble", "cedar"]});
    let nobody = json!({"gmail": []});
    let (nine, everywhere) = nine_sections();
    json!({
        "option": option(route).await,
        "option_as_local_choice":
            unsigned_option(route, "always_exact", json!([WITHOUT_SIGNING])).await,
        "option_declined": unsigned_option(route, "decline", features()).await,
        "option_with_two_rows": signed_option(route, two_sites()).await,
        "option_that_replaces": signed_option(route, replacing()).await,
        "option_with_check": option_with_check(route).await,
        "section": signed_sections(route, install_card(vec![gmail()]), two).await,
        "section_nobody": signed_sections(route, install_card(vec![gmail()]), nobody).await,
        "nine_sections": signed_sections(route, nine, everywhere).await,
        "section_refusals": section_refusals(route).await,
        "filed_again": filed_again(route).await,
    })
}

async fn filing_refusals() -> Value {
    let with = |change: &dyn Fn(&mut Permission)| {
        let mut permission = permission(1);
        change(&mut permission);
        email_card(permission.filed())
    };
    let change = |mut card: Value, pointer: &str, value: Value| {
        *card.pointer_mut(pointer).unwrap() = value;
        card
    };
    let mut once = with(&|_| {});
    once["transient_preview"] = json!({"label": "Email", "text": "Hello", "complete": true});
    once["options"][1]["once"] = json!(true);
    let mut no_label = with(&|_| {});
    no_label["options"][1]
        .as_object_mut()
        .unwrap()
        .remove("local_label");
    let mut wrong_name = with(&|_| {});
    wrong_name["options"][1]["grant"]["subject_names"] = json!({"@example/other": "Gmail"});
    let mut late = with(&|_| {});
    late["expires_in_ms"] = json!(700_000);
    let picks = || install_card(vec![gmail()]);
    let access = "/card_picks/sections/0/grant/access/0/subject";
    let cases = [
        ("option_without_local_label", no_label),
        ("option_with_once", once),
        (
            "option_with_two_holders",
            with(&|p| p.rows.push(row(agent("marble"), PACKAGE, "send"))),
        ),
        (
            "option_with_another_decision",
            with(&|p| p.decision = Decision::KeepExisting),
        ),
        (
            "option_from_another_issuer",
            with(&|p| {
                p.record_issuer = "claustrum";
                p.payload_issuer = "claustrum";
            }),
        ),
        ("option_with_name_of_nothing", wrong_name),
        ("card_outlives_its_permission", late),
        (
            "section_for_a_bot",
            change(
                picks(),
                access,
                json!({"kind": "bot", "id": "github_app:20418"}),
            ),
        ),
        (
            "section_for_a_secret",
            change(picks(), access, json!({"kind": "secret", "id": "token"})),
        ),
        (
            "section_with_one_fonso_twice",
            change(
                picks(),
                "/card_picks/sections/0/grant/records/0/holders/marble",
                holder("cedar"),
            ),
        ),
        (
            "section_from_another_issuer",
            change(
                picks(),
                "/card_picks/sections/0/grant/issuer",
                json!("claustrum"),
            ),
        ),
    ];
    let scene = Scene::new(ROUTES[0]).await;
    let mut refusals = serde_json::Map::new();
    for (name, card) in cases {
        let case = scene.filer("consent.request", card).await;
        assert_eq!(
            refusal_code(&case),
            "elicitation_invalid_request",
            "{name}: {case}"
        );
        refusals.insert(name.into(), case);
    }
    let (filed, _) = scene.file(email_card(permission(1).filed())).await;
    let mut other = email_card(permission(1).filed());
    other["title"] = json!("Send another email");
    let waits = scene.filer("consent.request", other).await;
    assert_eq!(refusal_code(&waits), "elicitation_request_conflict");
    refusals.insert(
        "permission_waits_on_another_card".into(),
        json!({"file": filed, "file_another": waits}),
    );
    scene.end().await;
    Value::Object(refusals)
}

/// Records that were signed where no card was shown.
async fn record_publish() -> Value {
    let mut scene = Scene::new(ROUTES[1]).await;
    let container = |id: u8, action: &str, later: i64, device: &Device| {
        let mut permission = Permission::new(id, "plexus", NOW + later);
        permission.rows = vec![row(agent("cedar"), PACKAGE, action)];
        let grant = permission.filed();
        let record = Record::decode(&decode(&grant["record_b64url"])).unwrap();
        let signer: Signer = device.signer();
        let signature = device.sign(&signing_input(&record, &signer));
        let payload = decode(&grant["payload_b64url"]);
        encode(&encode_container(&record, &signer, &signature, Some(&payload)).unwrap())
    };
    let (first, second) = (Device::p256(7), Device::p256(8));
    let publish = |containers: Vec<String>| json!({"containers_b64url": containers});
    let method = "fleet.record_publish";
    let queued = vec![
        container(1, "read", 0, &first),
        container(2, "read", 0, &first),
    ];
    let accepted = scene.app(method, publish(queued.clone())).await;
    let again = scene.app(method, publish(queued)).await;
    assert_eq!(accepted["reply"], again["reply"]);
    let later = scene
        .app(method, publish(vec![container(1, "read", 1_000, &second)]))
        .await;
    assert!(result(&later)["records"][0]["stays_b64url"].is_string());
    let mixed = vec![
        container(3, "read", 0, &first),
        container(1, "send", 0, &first),
    ];
    let conflict = scene.app(method, publish(mixed)).await;
    assert_eq!(refusal_code(&conflict), "elicitation_request_conflict");
    let agents_and_projects = module(
        &scene.handler,
        "agents-and-projects",
        &stamp("reserved:entorhinal"),
        method,
        publish(vec![container(3, "read", 0, &first)]),
    )
    .await;
    assert_eq!(
        result(&agents_and_projects)["records"][0]["state"],
        "queued"
    );
    let other_module = module(
        &scene.handler,
        "another-module",
        &stamp("reserved:plexus"),
        method,
        publish(vec![container(4, "read", 0, &first)]),
    )
    .await;
    assert_eq!(refusal_code(&other_module), "elicitation_operator_required");
    scene.end().await;
    json!({"publish": accepted, "same_containers_again": again,
        "same_permission_signed_later_on_another_device": later,
        "another_permission_under_the_same_id": conflict,
        "from_agents_and_projects": agents_and_projects,
        "from_another_module_refused": other_module})
}

/// A key book with a device's second key alone, for the module that enforces the
/// permission.
struct SecondKey<'a>(&'a Device);

impl KeyBook for SecondKey<'_> {
    fn device(&self, _: &str) -> Option<DeviceKey> {
        None
    }

    fn tap_device(&self, fingerprint: &str) -> Option<DeviceKey> {
        self.0.device(fingerprint)
    }

    fn computer(&self, _: &str) -> Vec<[u8; 32]> {
        vec![]
    }
}

fn check_tapped_container(read: &Value, grant: &Value, second: &Device) {
    let containers = result(read)["grant_containers"].as_array().unwrap();
    assert_eq!(containers.len(), 1);
    let context = Context {
        expected_kinds: &[Kind::Grant],
        fleet_id: &"12".repeat(16),
        machine_id: STUDIO,
        now_ms: NOW as u64,
        keys: &SecondKey(second),
        first_apply: true,
    };
    let verified = verify_tapped(&decode(&containers[0]["container_b64url"]), &context).unwrap();
    let record = Record::decode(&decode(&grant["record_b64url"])).unwrap();
    assert_eq!(verified.record, record);
}

/// What Connected Devices knows about a device with both keys.
fn both_keys(first: &Device, second: &Device) -> Value {
    let known = |device: &Device| {
        json!([{"fingerprint": device.fingerprint, "registered_at_ms": 1,
            "public_key_b64url": encode(&device.public_key())}])
    };
    json!({"devices": known(first), "tap_devices": known(second), "computers": []})
}

impl Scene {
    /// A phone with both keys, at the setting "tap".
    async fn with_second_key() -> (Self, Device) {
        let scene = Self::new(ROUTES[0]).await;
        let second = Device::p256(9);
        *scene.devices.key_book.lock().unwrap() = Some(both_keys(&scene.device, &second));
        scene.set("tap").await;
        (scene, second)
    }

    /// Deliver the person's setting as the CortexKit service does.
    async fn set(&self, value: &str) -> Value {
        let setting = json!({"card_check": value});
        let sources = [("/card_check".to_owned(), Layer::User)].into();
        let status = ConfigStatus::Unstamped;
        let view = ConfigView::new(1, setting.clone(), sources, vec![], status);
        self.handler.config_apply(view).await.unwrap();
        setting
    }

    async fn list(&mut self) -> Value {
        self.app(
            "consent.list_pending",
            json!({"clientFeatures": features()}),
        )
        .await
    }

    /// Send an answer that a tap isn't enough for.
    async fn needs_check(&mut self, params: Value) -> Value {
        let refused = self.app("consent.answer", params).await;
        assert_eq!(refusal_code(&refused), "elicitation_presence_required");
        assert!(result(&refused)["message"].is_string());
        assert_eq!(result(&refused)["elicitation"]["state"], "pending");
        refused
    }
}

fn signing(card: &Value) -> &Value {
    &card["options"][1]["grant"]["signing"]
}

async fn tapped() -> Value {
    let (mut scene, second) = Scene::with_second_key().await;
    let (filed, id) = scene.file(email_card(named(permission(1).filed()))).await;
    let list = scene.list().await;
    let card = &result(&list)["records"][0];
    assert_eq!(signing(card), "tap");
    let grant = card["options"][1]["grant"].clone();
    let mut params = choose(&id, "always_exact", features());
    let signed = sign(&second, &mut params, &[&grant]);
    let answer = scene.app("consent.answer", params).await;
    assert_eq!(result(&answer)["ok"], true, "{answer}");
    let read_back = scene.read_back(&id).await;
    for reply in [&result(&answer)["elicitation"], result(&read_back)] {
        assert!(reply.get("presence").is_none());
    }
    check_tapped_container(&read_back, &grant, &second);
    scene.end().await;
    json!({"file": filed, "list": list, "signed_with_tap": signed, "answer": answer,
        "requester_get": read_back})
}

/// The setting asks for the check while the card is open. An app that didn't read the
/// card again still sends the tap.
async fn stricter_setting() -> Value {
    let (mut scene, second) = Scene::with_second_key().await;
    let (filed, id) = scene.file(email_card(named(permission(1).filed()))).await;
    let list = scene.list().await;
    let grant = result(&list)["records"][0]["options"][1]["grant"].clone();
    let setting = scene.set("tap_and_check").await;
    let mut params = choose(&id, "always_exact", features());
    let tapped = sign(&second, &mut params, &[&grant]);
    let refused = scene.needs_check(params.clone()).await;
    let list_again = scene.list().await;
    assert_eq!(signing(&result(&list)["records"][0]), "tap");
    assert_eq!(signing(&result(&list_again)["records"][0]), "check");
    assert_ne!(result(&list)["revision"], result(&list_again)["revision"]);
    let signed = sign(&scene.device, &mut params, &[&grant]);
    let answer = scene.app("consent.answer", params).await;
    assert_eq!(result(&answer)["ok"], true, "{answer}");
    scene.end().await;
    json!({"file": filed, "list": list, "setting_becomes": setting,
        "signed_with_tap": tapped, "answer_with_tap_refused": refused,
        "list_again": list_again, "signed_with_check": signed, "answer": answer})
}

async fn tap_on_card_with_check() -> Value {
    let (mut scene, second) = Scene::with_second_key().await;
    let mut card = email_card(named(permission(1).filed()));
    card["require_presence"] = json!(true);
    let (filed, id) = scene.file(card).await;
    let get = scene.read(&id, features()).await;
    assert_eq!(signing(result(&get)), "check");
    let grant = result(&get)["options"][1]["grant"].clone();
    let mut params = choose(&id, "always_exact", features());
    let tapped = sign(&second, &mut params, &[&grant]);
    let refused = scene.needs_check(params.clone()).await;
    let signed = sign(&scene.device, &mut params, &[&grant]);
    let answer = scene.app("consent.answer", params).await;
    assert_eq!(result(&answer)["elicitation"]["presence"], "verified");
    scene.end().await;
    json!({"file": filed, "get": get, "signed_with_tap": tapped,
        "answer_with_tap_refused": refused, "signed_with_check": signed, "answer": answer})
}

/// Two ticked permissions, which one tap never signs, with `signing` of each.
async fn tap_on_sections(chat_holder: Value, says: [&str; 2]) -> Value {
    let (mut scene, second) = Scene::with_second_key().await;
    let mut chat = section("chat", 2, "plexus", NOW);
    chat["grant"]["records"][0]["holders"]["cedar"] = json!({"holder": chat_holder});
    let (filed, id) = scene.file(install_card(vec![gmail(), chat])).await;
    let ticks = json!({"gmail": ["cedar"], "chat": ["cedar"]});
    let picked = scene.picked(&id, &ticks).await;
    let grants: Vec<_> = result(&picked)["grants"]
        .as_array()
        .unwrap()
        .iter()
        .collect();
    let served: Vec<_> = grants.iter().map(|grant| &grant["signing"]).collect();
    assert_eq!(served, says);
    let mut params = with_picks(choose(&id, "install", features()), &ticks);
    let tapped = sign(&second, &mut params, &grants);
    let refused = scene.needs_check(params.clone()).await;
    params.as_object_mut().unwrap().remove("grantListSignature");
    let signed = sign(&scene.device, &mut params, &grants);
    let answer = scene.app("consent.answer", params).await;
    assert_eq!(result(&answer)["ok"], true, "{answer}");
    scene.end().await;
    json!({"file": filed, "picked_grants": picked, "signed_with_tap": tapped,
        "answer_with_tap_refused": refused, "signed_with_check": signed, "answer": answer})
}

async fn tap_over_something_else() -> Value {
    let (mut scene, second) = Scene::with_second_key().await;
    let (filed, id) = scene.file(email_card(named(permission(1).filed()))).await;
    let get = scene.read(&id, features()).await;
    let grant = result(&get)["options"][1]["grant"].clone();
    let mut params = choose(&id, "always_exact", features());
    sign(&second, &mut params, &[&grant]);
    params["grantSignatures"][0]["signature_b64url"] = json!(encode(&second.sign(b"another text")));
    let refused = scene.app("consent.answer", params).await;
    assert_eq!(refusal_code(&refused), "elicitation_invalid_answer");
    let get_again = scene.read(&id, features()).await;
    assert_eq!(result(&get_again), result(&get));
    scene.end().await;
    json!({"file": filed, "get": get, "answer_refused": refused, "get_again": get_again})
}

/// Permissions that a second key signs after a tap, and where that isn't enough.
async fn tap() -> Value {
    let agent = json!({"kind": "agent", "agent_id": "agent-cedar"});
    json!({
        "setting": {"card_check": "tap"},
        "key_book": both_keys(&Device::p256(7), &Device::p256(9)),
        "option": tapped().await,
        "option_after_stricter_setting": stricter_setting().await,
        "option_on_card_with_check": tap_on_card_with_check().await,
        "sections_with_one_everyday":
            tap_on_sections(json!({"kind": "computer"}), ["tap", "check"]).await,
        "sections_with_two_everyday": tap_on_sections(agent, ["tap", "tap"]).await,
        "signature_over_something_else": tap_over_something_else().await,
    })
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let mut values = BTreeMap::new();
    for route in ROUTES {
        values.insert(format!("{}.json", route.0), on_route(route).await);
    }
    values.insert("filing-refusals.json".into(), filing_refusals().await);
    values.insert("record-publish.json".into(), record_publish().await);
    values.insert("tap.json".into(), tap().await);
    list_signature::files(CORPUS, values)
}
