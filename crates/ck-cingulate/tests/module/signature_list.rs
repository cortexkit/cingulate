//! `signatureList`: a card says whether this computer takes one signature for
//! all of its permissions.

use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicUsize, Ordering},
};

use super::*;

const LIST: &str = "signature-list/v1";
const CONNECTION_FEATURES: [&str; 4] = FLEET_FEATURES;
const BATCH_FEATURES: [&str; 4] = [
    "grant-card",
    "grant-card-groups",
    "grant-card-secrets",
    "grant-card-batch",
];

enum ModuleList {
    /// The capabilities of each listed module, and whether it runs.
    Modules(BTreeMap<&'static str, (Vec<&'static str>, bool)>),
    Unreadable,
    Silent,
}

fn listed(modules: &[(&'static str, bool)]) -> ModuleList {
    let modules = modules.iter().map(|(module, capable)| {
        let provides = if *capable {
            vec!["a/v1", LIST]
        } else {
            vec!["a/v1"]
        };
        (*module, (provides, true))
    });
    ModuleList::Modules(modules.collect())
}

/// The service with a module list that a test can replace, counting its reads.
struct Service {
    list: Mutex<ModuleList>,
    reads: AtomicUsize,
}

impl Service {
    fn set(&self, list: ModuleList) {
        *self.list.lock().unwrap() = list;
    }

    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl PermissionsRuntime for Service {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let modules: Vec<_> = match &*self.list.lock().unwrap() {
            ModuleList::Modules(modules) => modules
                .iter()
                .map(|(module, (provides, running))| {
                    json!({"module_id":module,"ready":running,"roles":[],"control_ops":[],
                        "state":if *running { "running" } else { "stopped" },
                        "capabilities":{"provides":provides,"requires":[],"must_never_reach":[]}})
                })
                .collect(),
            ModuleList::Unreadable => return Err("catalog lost".into()),
            ModuleList::Silent => vec![],
        };
        if matches!(*self.list.lock().unwrap(), ModuleList::Silent) {
            std::future::pending::<()>().await;
        }
        Ok(PermissionsCatalog {
            list: serde_json::from_value(json!({"generation":1,"modules":modules})).unwrap(),
            complete: Some(false),
        })
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        ComputersRead(Some(LOCAL))
            .call(module, method, params)
            .await
    }
}

async fn fixture(list: ModuleList) -> (Fixture, Arc<Service>) {
    let f = Fixture::open(Some("m1")).await;
    let service = Arc::new(Service {
        list: Mutex::new(list),
        reads: AtomicUsize::new(0),
    });
    f.handler.set_permissions_runtime(service.clone());
    (f, service)
}

async fn get(f: &Fixture, id: &str, features: &[&str]) -> Value {
    let params = json!({"elicitationId":id,"clientFeatures":features});
    ok(&f.handler, &paired_phone(), "consent.get", params).await
}

async fn list(f: &Fixture, features: &[&str]) -> Value {
    let params = json!({"clientFeatures":features});
    ok(&f.handler, &paired_phone(), "consent.list_pending", params).await
}

fn key(n: u8, id: u8) -> Value {
    entry(
        n,
        Spec {
            id,
            ..Spec::default()
        },
    )
}

fn keys_and_connection(first: u8) -> Value {
    let source = connect_flow_samples::source(true);
    filing(vec![
        key(first, first),
        fleet_entry(&source, "connection-item"),
    ])
}

/// A batch card of a guard that isn't the vault.
async fn file_service_connections_batch(f: &Fixture) -> String {
    let records: Vec<_> = [0x51, 0x52]
        .into_iter()
        .map(|id| {
            let mut row = row(
                &Spec {
                    agent_holder: true,
                    ..Spec::default()
                },
                "unused",
            );
            row.holder = Holder::Agent {
                agent_id: "agent-A".into(),
                workers: None,
            };
            row.subject = Subject {
                kind: SubjectKind::Connection,
                id: "connection:github".into(),
                destination: None,
            };
            signable(id, "plexus", Decision::KeepExisting, row)
        })
        .collect();
    let filing = json!({"kind":"grant","grant":{"records":records}});
    f.request(&stamp("reserved:plexus"), filing).await
}

fn signable(id: u8, issuer: &str, decision: Decision, row: RowInput) -> Value {
    let input = GrantInput {
        grant_id: grant_id(id),
        issuer: issuer.into(),
        decision,
        rows: vec![row],
        computers: vec![LOCAL.into()],
        expires_at_ms: None,
        replaces: vec![],
    };
    let payload = GrantPayload::encode(input, ISSUED as i64).unwrap();
    let record = Record::Grant(Grant {
        id: grant_id(id),
        fleet_id: "12".repeat(16),
        issuer: issuer.into(),
        computers: Computers::Listed(vec![LOCAL.into()]),
        payload_digest: payload.payload_digest(),
        issued_at_ms: ISSUED,
        deliver_until_ms: DELIVERY,
    });
    json!({
        "record_b64url":URL_SAFE_NO_PAD.encode(record.canonical_bytes().unwrap()),
        "payload_b64url":URL_SAFE_NO_PAD.encode(payload.canonical_bytes()),
    })
}

#[tokio::test]
async fn a_card_takes_one_signature_only_if_each_of_its_readers_does() {
    let (f, service) = fixture(ModuleList::Unreadable).await;
    let two_keys = f.request(&basal(), two_grants()).await;
    let with_connection = f.request(&basal(), keys_and_connection(13)).await;
    let batch = file_service_connections_batch(&f).await;
    let mut stopped = listed(&[("claustrum", true), ("callosum", true)]);
    if let ModuleList::Modules(modules) = &mut stopped {
        modules.get_mut("claustrum").unwrap().1 = false;
    }
    // For the two cards that the vault enforces, and for the one of another guard.
    for (name, modules, vaults, others) in [
        (
            "all",
            listed(&[("claustrum", true), ("callosum", true), ("plexus", true)]),
            true,
            true,
        ),
        (
            "vault too old",
            listed(&[("claustrum", false), ("callosum", true), ("plexus", true)]),
            false,
            true,
        ),
        (
            "Connected Devices too old",
            listed(&[("claustrum", true), ("callosum", false), ("plexus", true)]),
            false,
            false,
        ),
        (
            "guard too old",
            listed(&[("claustrum", true), ("callosum", true), ("plexus", false)]),
            true,
            false,
        ),
        (
            "vault not listed",
            listed(&[("callosum", true), ("plexus", true)]),
            false,
            true,
        ),
        (
            "Connected Devices not listed",
            listed(&[("claustrum", true), ("plexus", true)]),
            false,
            false,
        ),
        ("vault stopped", stopped, true, false),
        ("no module", listed(&[]), false, false),
        ("unreadable", ModuleList::Unreadable, false, false),
    ] {
        service.set(modules);
        for (id, features, expected) in [
            (&two_keys, &FEATURES[..], vaults),
            (&with_connection, &CONNECTION_FEATURES[..], vaults),
            (&batch, &BATCH_FEATURES[..], others),
        ] {
            let card = get(&f, id, features).await;
            assert_eq!(card["signatureList"], expected, "{name}: {card}");
            let listed = list(&f, features).await;
            let mut records = listed["records"].as_array().unwrap().iter();
            let listed = records.find(|card| card["elicitationId"] == **id).unwrap();
            assert_eq!(*listed, card, "{name}");
        }
    }
    // The requester has no use for the member.
    let read = requester_card(&f, &basal(), &two_keys).await;
    assert!(read.get("signature_list").is_none() && read.get("signatureList").is_none());
}

#[tokio::test]
async fn only_an_open_card_with_several_signed_things_has_the_member() {
    let (f, service) = fixture(listed(&[("claustrum", true), ("callosum", true)])).await;
    let source = connect_flow_samples::source(true);
    let one_key = f.request(&basal(), filing(vec![key(11, 0x39)])).await;
    let connection = filing(vec![fleet_entry(&source, "connection-item")]);
    let connection = f.request(&basal(), connection).await;
    let plain = f.request(&carrier(), body()).await;
    for id in [&one_key, &connection, &plain] {
        let card = get(&f, id, &CONNECTION_FEATURES).await;
        assert_eq!(card["state"], "pending");
        assert!(card.get("signatureList").is_none(), "{card}");
    }
    let cards = list(&f, &CONNECTION_FEATURES).await;
    assert_eq!(cards["records"].as_array().unwrap().len(), 3);
    assert_eq!(service.reads(), 0, "no card needs the module list");

    let two_keys = f.request(&basal(), two_grants()).await;
    // A reader that doesn't get the card doesn't pay for it either.
    list(&f, &["secret-use-approval"]).await;
    assert_eq!(service.reads(), 0);
    assert_eq!(get(&f, &two_keys, &FEATURES).await["signatureList"], true);
    assert_eq!(service.reads(), 1);
    let decline = answer_params(&two_keys, "decline", &FEATURES, None);
    let answer = ok(&f.handler, &paired_phone(), "consent.answer", decline).await;
    assert_eq!(answer["ok"], true);
    assert!(answer["elicitation"].get("signatureList").is_none());
    let settled = get(&f, &two_keys, &FEATURES).await;
    assert_eq!(settled["state"], "answered");
    assert!(settled.get("signatureList").is_none());
    assert_eq!(service.reads(), 1);
}

#[tokio::test]
async fn a_list_reads_the_module_list_once_and_an_update_changes_its_revision() {
    let (f, service) = fixture(listed(&[("claustrum", false), ("callosum", true)])).await;
    for (a, b) in [(0x31, 0x32), (0x33, 0x34), (0x35, 0x36)] {
        f.request(&basal(), filing(vec![key(11, a), key(12, b)]))
            .await;
    }
    let members = |reply: &Value| -> Vec<Value> {
        let records = reply["records"].as_array().unwrap().iter();
        records.map(|card| card["signatureList"].clone()).collect()
    };
    let before = list(&f, &FEATURES).await;
    assert_eq!(members(&before), [false, false, false]);
    assert_eq!(service.reads(), 1);
    let phone = paired_phone();
    let again = || {
        let params = json!({"clientFeatures":FEATURES,"if_revision":before["revision"]});
        ok(&f.handler, &phone, "consent.list_pending", params)
    };
    assert_eq!(again().await["unchanged"], true);
    // The vault is updated. No card changed, but the app must not keep its copy.
    service.set(listed(&[("claustrum", true), ("callosum", true)]));
    assert_eq!(members(&again().await), [true, true, true]);
    assert_eq!(service.reads(), 3);
}

#[tokio::test]
async fn a_silent_module_list_neither_loses_nor_holds_up_a_card() {
    let (f, service) = fixture(ModuleList::Silent).await;
    let id = f.request(&basal(), two_grants()).await;
    // `ok` gives each call one second.
    assert_eq!(get(&f, &id, &FEATURES).await["signatureList"], false);
    let cards = list(&f, &FEATURES).await;
    assert_eq!(cards["records"][0]["signatureList"], false);
    assert_eq!(service.reads(), 2);
}

#[tokio::test]
async fn a_watched_card_has_the_member() {
    let (f, _) = fixture(listed(&[("claustrum", true), ("callosum", true)])).await;
    let (send, mut items) = mpsc::unbounded_channel();
    let handler = f.handler.clone();
    let request = json!({"method":"consent.watch_pending","params":{"clientFeatures":FEATURES}});
    let request = serde_json::to_vec(&request).unwrap();
    tokio::spawn(async move {
        handler
            .handle_watch_stamped(&paired_phone(), &request, &OperatorWatch(send))
            .await
    });
    assert_eq!(next_operator_item(&mut items).await["type"], "reread");
    let id = f.request(&basal(), two_grants()).await;
    let changed = next_operator_item(&mut items).await;
    assert_eq!(changed["card"]["elicitationId"], id);
    assert_eq!(changed["card"]["signatureList"], true);
}

/// The member informs the app. The answer is judged by itself.
#[tokio::test]
async fn an_answer_with_a_list_is_accepted_whatever_the_card_said() {
    let (f, service) = fixture(ModuleList::Unreadable).await;
    let filing = two_grants();
    let id = f.request(&basal(), filing.clone()).await;
    assert_eq!(get(&f, &id, &FEATURES).await["signatureList"], false);
    let entries = filing["flow_install"]["secrets"].as_array().unwrap();
    let mut digests: Vec<_> = entries
        .iter()
        .map(|entry| entry["grant"]["record_b64url"].as_str().unwrap())
        .map(|record| {
            format!(
                "{:x}",
                Sha256::digest(URL_SAFE_NO_PAD.decode(record).unwrap())
            )
        })
        .collect();
    digests.sort();
    let mut answer = answer_params(&id, "install", &FEATURES, None);
    answer["grantListSignature"] =
        json!({"signer":SIGNER,"digests":digests,"signature_b64url":der(1)});
    let reply = ok(&f.handler, &paired_phone(), "consent.answer", answer).await;
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(
        service.reads(),
        1,
        "only the card asked for the module list"
    );
    assert_eq!(outbox(&f).len(), 2);
}
