use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ck_cingulate::{
    fleet_records::{RecordsBucket, RecordsEntry},
    Handler, Options, Stamp,
};
use cortexkit_bus_client::{CreateOutcome, Error};
use cortexkit_fleet_records::{
    bucket_key, encode_container, Record, Setting, SettingSubject, Signer,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{HandlerOutcome, RouteBindRequest, RouteHandle};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    BindIdentity, Principal, RouteTarget,
};

#[derive(Default)]
struct Hub(Mutex<State>);

#[derive(Default)]
struct State {
    entry: Option<(String, RecordsEntry)>,
    offline: bool,
}

#[async_trait]
impl RecordsBucket for Hub {
    async fn get(&self, key: &str) -> Result<Option<RecordsEntry>, Error> {
        let state = self.0.lock().unwrap();
        if state.offline {
            return Err(Error::Nats("offline".into()));
        }
        Ok(state.entry.as_ref().map(|(stored_key, entry)| {
            assert_eq!(stored_key, key);
            RecordsEntry {
                value: entry.value.clone(),
                revision: entry.revision,
            }
        }))
    }

    async fn create_or_same(&self, _: &str, _: &[u8]) -> Result<CreateOutcome, Error> {
        panic!("a setting publish cannot use the grant outbox")
    }

    async fn compare_and_set(
        &self,
        key: &str,
        value: &[u8],
        revision: Option<u64>,
    ) -> Result<(), Error> {
        let mut state = self.0.lock().unwrap();
        assert_eq!(
            state.entry.as_ref().map(|(_, entry)| entry.revision),
            revision
        );
        state.entry = Some((
            key.into(),
            RecordsEntry {
                value: value.to_vec(),
                revision: revision.unwrap_or(0) + 1,
            },
        ));
        Ok(())
    }
}

fn stamp(surface: &str) -> Stamp {
    let (harness, principal) = match surface {
        "module" => (
            "module".to_owned(),
            Principal::Reserved {
                module_id: "plexus".into(),
            },
        ),
        "paired_app" | "paired_phone" => (
            format!(
                "fed-{}:{}",
                surface.trim_start_matches("paired_"),
                "cd".repeat(16)
            ),
            Principal::Reserved {
                module_id: "callosum".into(),
            },
        ),
        _ => ("desktop".to_owned(), Principal::Direct),
    };
    let peer = RouteBindPeer::new()
        .with_operator_app((surface == "desktop").then(|| OperatorApp::new("alfonso-desktop", 1)));
    Stamp::from_bind(
        &RouteBindRequest::new(
            RouteHandle::detached(1, 1),
            RouteTarget::ManagementSurface {
                module_id: "cingulate".into(),
            },
            BindIdentity::new(harness, "ignored"),
        )
        .with_principal(principal)
        .with_peer(peer),
    )
}

fn setting(id: &str, supersedes: Option<&str>, payload: &[u8]) -> Record {
    Record::Setting(Setting {
        id: id.repeat(32),
        fleet_id: "1".repeat(32),
        issuer: "2".repeat(32),
        subject: SettingSubject {
            guard: "plexus".into(),
            key: "notes".into(),
        },
        value_digest: format!("{:x}", Sha256::digest(payload)),
        generation: if supersedes.is_some() { 2 } else { 1 },
        supersedes: supersedes.map(|id| id.repeat(32)),
        issued_at_ms: 1_800_000_000_000,
    })
}

fn request(record: &Record, payload: &[u8], signature: &[u8]) -> Value {
    json!({
        "method": "fleet.setting_publish",
        "params": {
            "record_b64url": URL_SAFE_NO_PAD.encode(record.canonical_bytes().unwrap()),
            "payload_b64url": URL_SAFE_NO_PAD.encode(payload),
            "signer": "ab".repeat(32),
            "signature_b64url": URL_SAFE_NO_PAD.encode(signature),
        }
    })
}

async fn served(handler: &Handler, route: &str, request: &Value) -> Value {
    match handler
        .handle_stamped(&stamp(route), &serde_json::to_vec(request).unwrap())
        .await
    {
        HandlerOutcome::Response(bytes) => serde_json::from_slice(&bytes).unwrap(),
        HandlerOutcome::Error { code, message } => json!({"error":{"code":code,"message":message}}),
        other => panic!("unexpected outcome: {other:?}"),
    }
}

async fn scenario(
    handler: &Handler,
    hub: &Hub,
    name: &str,
    route: &str,
    request: Value,
    write: Option<(&Record, &[u8], &[u8])>,
) -> Value {
    let revision = || {
        hub.0
            .lock()
            .unwrap()
            .entry
            .as_ref()
            .map(|(_, entry)| entry.revision)
    };
    let before = revision();
    let reply = served(handler, route, &request).await;
    let mut case = json!({"name":name,"route":route,"request":request,"reply":reply});
    if let Some((record, payload, signature)) = write {
        assert_eq!(revision(), Some(before.unwrap_or(0) + 1), "{name}");
        let key = bucket_key(record).unwrap();
        let signer = Signer::Device {
            fingerprint: "ab".repeat(32),
        };
        let encoded = encode_container(record, &signer, signature, Some(payload)).unwrap();
        let state = hub.0.lock().unwrap();
        let (actual_key, entry) = state.entry.as_ref().unwrap();
        assert_eq!((actual_key, &entry.value), (&key, &encoded), "{name}");
        case["write"] = json!({"key": key, "value_b64url": URL_SAFE_NO_PAD.encode(encoded)});
    } else {
        assert_eq!(revision(), before, "{name}");
    }
    case
}

pub async fn generate(root: &Path) -> BTreeMap<&'static str, Vec<u8>> {
    let handler = Handler::new(Options::default());
    let hub = Arc::new(Hub::default());
    handler.start_records_publisher(hub.clone());
    let set = br#"{"set":{"enabled":true}}"#;
    let clear = br#"{"clear":true}"#;
    let rsa = [0x19; 256];
    let der = [0x30, 6, 2, 1, 1, 2, 1, 1];
    let first = setting("a", None, set);
    let second = setting("b", Some("a"), clear);
    let initial = request(&first, set, &rsa);
    let followup = request(&second, clear, &der);

    let mut cases = Vec::new();
    let mut bad_signature = initial.clone();
    bad_signature["params"]["signature_b64url"] = json!("AAA=");
    let mut wrong_kind = initial.clone();
    let grant_cases: Value =
        serde_json::from_slice(&fs::read(root.join("../grant-card-v1/cases.json")).unwrap())
            .unwrap();
    wrong_kind["params"]["record_b64url"] =
        grant_cases["approvals"]["p256"]["file"]["params"]["grant"]["record_b64url"].clone();
    for (name, route, input) in [
        ("module_refused", "module", initial.clone()),
        ("plain_direct_refused", "plain_direct", initial.clone()),
        ("wrong_record_kind", "desktop", wrong_kind),
        (
            "wrong_payload_digest",
            "desktop",
            request(&first, clear, &rsa),
        ),
        (
            "bad_payload_shape",
            "desktop",
            request(
                &setting("a", None, br#"{"clear":false}"#),
                br#"{"clear":false}"#,
                &rsa,
            ),
        ),
        ("bad_signature_encoding", "desktop", bad_signature),
        ("absent_predecessor", "paired_phone", followup.clone()),
    ] {
        cases.push(scenario(&handler, &hub, name, route, input, None).await);
    }
    cases.push(
        scenario(
            &handler,
            &hub,
            "publish_set",
            "desktop",
            initial.clone(),
            Some((&first, set, &rsa)),
        )
        .await,
    );
    cases.push(
        scenario(
            &handler,
            &hub,
            "identical_republish",
            "paired_app",
            initial.clone(),
            None,
        )
        .await,
    );
    cases.push(
        scenario(
            &handler,
            &hub,
            "record_conflict",
            "paired_phone",
            request(&first, set, &der),
            None,
        )
        .await,
    );
    cases.push(
        scenario(
            &handler,
            &hub,
            "publish_clear",
            "paired_phone",
            followup,
            Some((&second, clear, &der)),
        )
        .await,
    );
    cases.push(
        scenario(
            &handler,
            &hub,
            "newer_record_already_present",
            "desktop",
            initial.clone(),
            None,
        )
        .await,
    );
    hub.0.lock().unwrap().offline = true;
    cases.push(scenario(&handler, &hub, "hub_unavailable", "desktop", initial, None).await);

    let mut encoded =
        serde_json::to_vec_pretty(&json!({"tag":"fleet-setting-publish-v1","cases":cases}))
            .unwrap();
    encoded.push(b'\n');
    let mut files = BTreeMap::from([
        ("README.md", fs::read(root.join("README.md")).unwrap()),
        ("cases.json", encoded),
    ]);
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS", sums.into_bytes());
    files
}
