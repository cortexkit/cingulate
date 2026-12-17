use std::{collections::BTreeMap, fs};

use ck_cingulate::Stamp;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{HandlerOutcome, RouteBindRequest, RouteHandle};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    BindIdentity, Principal, RouteTarget,
};

use crate::{
    support::{corpus, worker::principal, Fixture},
    watch_pending::{Watch, INSTANCE},
};

pub const CORPUS: &str = "vault-recovery-passkey-served-v1.1";
const SOURCE: &str = "vault-recovery-passkey-served-v1";
const FEATURE: &str = "vault-recovery-passkey";
const FILED_AT: i64 = 1_800_000_000_000;
const DEADLINE: i64 = 1_800_000_600_000;
const PHONE_DEVICE: &str = "11111111111111111111111111111111";
const DESKTOP_DEVICE: &str = "22222222222222222222222222222222";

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

fn phone() -> Stamp {
    bind(
        &format!("fed-phone:{PHONE_DEVICE}"),
        principal("callosum"),
        RouteBindPeer::new().with_peer_build(Some("production".into())),
    )
}

fn paired_desktop() -> Stamp {
    bind(
        &format!("fed-app:{DESKTOP_DEVICE}"),
        principal("callosum"),
        RouteBindPeer::new(),
    )
}

fn local_desktop() -> Stamp {
    bind(
        "desktop",
        Principal::Direct,
        RouteBindPeer::new().with_operator_app(Some(OperatorApp::new("alfonso-desktop", 5))),
    )
}

fn answer(id: &str, choice: &str) -> Value {
    json!({"elicitationId":id,"choiceId":choice,"clientFeatures":[FEATURE]})
}

fn add(files: &mut BTreeMap<String, Vec<u8>>, name: &str, bytes: Vec<u8>) {
    assert!(files.insert(name.into(), bytes).is_none(), "{name}");
}

async fn call(
    files: &mut BTreeMap<String, Vec<u8>>,
    name: &str,
    f: &Fixture,
    stamp: &Stamp,
    method: &str,
    params: Value,
) -> Value {
    let request = serde_json::to_vec(&json!({"method":method,"params":params})).unwrap();
    let reply = match f.handler.handle_stamped(stamp, &request).await {
        HandlerOutcome::Response(bytes) => bytes,
        error => crate::watch_pending::refusal(error),
    };
    let value = serde_json::from_slice(&reply).unwrap();
    add(files, &format!("{name}-request.json"), request);
    add(files, &format!("{name}-reply.json"), reply);
    value
}

async fn changed(
    files: &mut BTreeMap<String, Vec<u8>>,
    name: &str,
    watch: &mut Watch,
    card: &Value,
) {
    let item = watch.next().await;
    let value: Value = serde_json::from_slice(&item).unwrap();
    assert_eq!(value["type"], "changed", "{name}");
    assert_eq!(&value["card"], card, "{name}");
    add(files, name, item);
}

async fn fixture() -> Fixture {
    let f = Fixture::open(None).await;
    f.clock.set(FILED_AT);
    f.pin_store_instance(INSTANCE);
    f
}

async fn file(f: &Fixture, owner: &Stamp, request: &[u8]) -> (Vec<u8>, String) {
    let reply = match f.handler.handle_stamped(owner, request).await {
        HandlerOutcome::Response(bytes) => bytes,
        other => panic!("filing did not succeed: {other:?}"),
    };
    let envelope: Value = serde_json::from_slice(&reply).unwrap();
    let id = envelope["result"]["elicitation_id"]
        .as_str()
        .expect("filing reply has a string elicitation_id");
    assert_eq!(envelope, json!({"result":{"elicitation_id":id}}));
    (reply, id.into())
}

async fn ready_watch(f: &Fixture, stamp: &Stamp, features: &Value) -> Watch {
    let mut watch = Watch::open(&f.handler, stamp, features.clone());
    assert_eq!(watch.next_value().await, json!({"type":"reread"}));
    watch
}

async fn close_watch(watch: Watch) {
    watch.unsubscribe();
    assert!(matches!(watch.outcome().await, HandlerOutcome::Streamed));
}

fn filing_request(filing: &[u8]) -> Vec<u8> {
    // Preserve the vault statement's checked-in bytes rather than reserializing it.
    let mut request = br#"{"method":"consent.request","params":"#.to_vec();
    request.extend_from_slice(filing);
    request.push(b'}');
    request
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let root = corpus(CORPUS);
    let filing = fs::read(corpus(SOURCE).join("card.filing.json")).unwrap();
    assert_eq!(
        format!("{:x}", Sha256::digest(&filing)),
        "c69445b4d215f6fc8309bad0b4b27d35754ec17bb37af7c0e501e12ee502c08f"
    );
    let params: Value = serde_json::from_slice(&filing).unwrap();
    assert!(params.get("require_presence").is_none());
    let filing_request = filing_request(&filing);
    let owner = bind("claustrum", principal("claustrum"), RouteBindPeer::new());
    let production = phone();
    let paired = paired_desktop();
    let desktop = local_desktop();
    let features = json!({"clientFeatures":[FEATURE]});
    let mut files = BTreeMap::new();
    add(&mut files, "card.filing.json", filing);

    let f = fixture().await;
    let mut watch = ready_watch(&f, &desktop, &features).await;
    let (filed, id) = file(&f, &owner, &filing_request).await;
    add(
        &mut files,
        "recovery-passkey-filing-request.json",
        filing_request.clone(),
    );
    add(
        &mut files,
        "recovery-passkey-filing-reply.json",
        filed.clone(),
    );
    let get = json!({"elicitationId":id,"clientFeatures":[FEATURE]});
    let card = call(
        &mut files,
        "desktop-get",
        &f,
        &desktop,
        "consent.get",
        get.clone(),
    )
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
    let list = call(
        &mut files,
        "desktop-list",
        &f,
        &desktop,
        "consent.list_pending",
        features.clone(),
    )
    .await;
    assert_eq!(list["result"]["records"], json!([card]));
    changed(&mut files, "desktop-watch-created.json", &mut watch, &card).await;
    close_watch(watch).await;

    let list = call(
        &mut files,
        "desktop-no-feature-list",
        &f,
        &desktop,
        "consent.list_pending",
        json!({}),
    )
    .await;
    assert_eq!(list["result"]["records"], json!([]));
    let mut without_feature = json!({"elicitationId":id});
    let reply = call(
        &mut files,
        "desktop-no-feature-get",
        &f,
        &desktop,
        "consent.get",
        without_feature.clone(),
    )
    .await;
    assert_eq!(reply["code"], "elicitation_not_found");
    without_feature["choiceId"] = json!("allow");
    let reply = call(
        &mut files,
        "answer-refused-desktop-no-feature",
        &f,
        &desktop,
        "consent.answer",
        without_feature,
    )
    .await;
    assert_eq!(reply["code"], "elicitation_vault_recovery_passkey_required");

    for (route, reader) in [
        ("phone", &production),
        ("paired-desktop", &paired),
        ("desktop", &desktop),
    ] {
        for choice in ["allow", "decline"] {
            let f = fixture().await;
            assert_eq!(
                file(&f, &owner, &filing_request).await,
                (filed.clone(), id.clone())
            );
            f.clock.set(FILED_AT + 1);
            let reply = call(
                &mut files,
                &format!("answer-{route}-{choice}"),
                &f,
                reader,
                "consent.answer",
                answer(&id, choice),
            )
            .await;
            let result = &reply["result"];
            assert_eq!(result["ok"], true, "{route}/{choice}");
            assert_eq!(result["alreadyAnswered"], false, "{route}/{choice}");
            assert_eq!(
                result["elicitation"]["answeredChoiceId"], choice,
                "{route}/{choice}"
            );
            match route {
                "desktop" => {
                    assert_eq!(result["elicitation"]["answeredSurface"], "operator_app");
                    assert!(result["elicitation"].get("answeredDevice").is_none());
                }
                "phone" => {
                    assert_eq!(result["elicitation"]["answeredDevice"], PHONE_DEVICE);
                    assert!(result["elicitation"].get("answeredSurface").is_none());
                }
                "paired-desktop" => {
                    assert_eq!(result["elicitation"]["answeredDevice"], DESKTOP_DEVICE);
                    assert!(result["elicitation"].get("answeredSurface").is_none());
                }
                _ => unreachable!(),
            }
        }
    }

    let expired = fixture().await;
    assert_eq!(
        file(&expired, &owner, &filing_request).await,
        (filed.clone(), id.clone())
    );
    expired.clock.set(DEADLINE);
    let reply = call(
        &mut files,
        "answer-desktop-after-expired-allow",
        &expired,
        &desktop,
        "consent.answer",
        answer(&id, "allow"),
    )
    .await;
    assert_eq!(reply["code"], "elicitation_expired");

    let withdrawn = fixture().await;
    assert_eq!(
        file(&withdrawn, &owner, &filing_request).await,
        (filed, id.clone())
    );
    withdrawn.clock.set(FILED_AT + 1);
    let reply = call(
        &mut files,
        "requester-withdraw",
        &withdrawn,
        &owner,
        "consent.withdraw",
        json!({"elicitation_id":id}),
    )
    .await;
    assert_eq!(reply["result"]["state"], "withdrawn");
    let reply = call(
        &mut files,
        "answer-desktop-after-withdrawn-allow",
        &withdrawn,
        &desktop,
        "consent.answer",
        answer(&id, "allow"),
    )
    .await;
    assert_eq!(reply["result"]["ok"], false);
    assert_eq!(reply["result"]["code"], "conflict");
    assert_eq!(reply["result"]["elicitation"]["state"], "withdrawn");

    add(
        &mut files,
        "README.md",
        fs::read(root.join("README.md")).unwrap(),
    );
    let sums = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect::<String>();
    add(&mut files, "SHA256SUMS", sums.into_bytes());
    files
}
