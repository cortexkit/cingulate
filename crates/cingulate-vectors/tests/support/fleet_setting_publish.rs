use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ck_cingulate::{
    fleet_records::{RecordsBucket, RecordsPosition, RecordsRead},
    Handler, Options, Stamp,
};
use cortexkit_bus_client::{CreateOutcome, Error};
use cortexkit_fleet_records::{
    bucket_key, encode_container, fingerprint, signing_input, Record, Setting, SettingSubject,
    Signer,
};
use p256::ecdsa::{
    signature::{Signer as _, Verifier as _},
    Signature, SigningKey,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{HandlerOutcome, RouteBindRequest, RouteHandle};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    BindIdentity, Principal, RouteTarget,
};

#[derive(Default)]
pub struct Hub(Mutex<State>);

impl Hub {
    /// The key that holds a setting, and its value.
    pub fn written(&self) -> Option<(String, Vec<u8>)> {
        let state = self.0.lock().unwrap();
        (state.entry.as_ref()).map(|(key, entry)| (key.clone(), entry.value.clone()))
    }
}

#[derive(Default)]
struct State {
    /// Which creation of the bucket this is. Revisions start again in the next one.
    creation: u64,
    entry: Option<(String, Entry)>,
    offline: bool,
}

struct Entry {
    value: Vec<u8>,
    revision: u64,
}

struct Position {
    creation: u64,
    key: String,
    revision: Option<u64>,
}

#[async_trait]
impl RecordsBucket for Hub {
    async fn read(&self, key: &str) -> Result<RecordsRead, Error> {
        let state = self.0.lock().unwrap();
        if state.offline {
            return Err(Error::Nats("offline".into()));
        }
        let entry = state.entry.as_ref().map(|(stored_key, entry)| {
            assert_eq!(stored_key, key);
            entry
        });
        Ok(RecordsRead {
            value: entry.map(|entry| entry.value.clone()),
            position: RecordsPosition::new(Position {
                creation: state.creation,
                key: key.into(),
                revision: entry.map(|entry| entry.revision),
            }),
        })
    }

    async fn create_or_same(&self, _: &str, _: &[u8]) -> Result<CreateOutcome, Error> {
        panic!("a setting publish cannot use the grant outbox")
    }

    async fn update_at(&self, position: &RecordsPosition, value: &[u8]) -> Result<(), Error> {
        let position: &Position = position.get().expect("a position from this hub");
        let mut state = self.0.lock().unwrap();
        if state.creation != position.creation {
            return Err(Error::BucketReplaced {
                bucket: "fleet-records".into(),
            });
        }
        assert_eq!(
            state.entry.as_ref().map(|(_, entry)| entry.revision),
            position.revision
        );
        state.entry = Some((
            position.key.clone(),
            Entry {
                value: value.to_vec(),
                revision: position.revision.unwrap_or(0) + 1,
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

pub async fn served(handler: &Handler, route: &str, request: &Value) -> Value {
    match handler
        .handle_stamped(&stamp(route), &serde_json::to_vec(request).unwrap())
        .await
    {
        HandlerOutcome::Response(bytes) => serde_json::from_slice(&bytes).unwrap(),
        // Keep only the code and message in these samples; the frame can also have a detail.
        HandlerOutcome::Error { code, message }
        | HandlerOutcome::ErrorWithDetail { code, message, .. } => {
            json!({"error":{"code":code,"message":message}})
        }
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
        let expected = Some((key.clone(), encoded.clone()));
        assert_eq!(hub.written(), expected, "{name}");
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

/// P-256 SPKI DER prefix before the 65-byte uncompressed SEC1 point.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A,
    0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// Same as [`scenario`], but the expected container uses the daemon test key.
async fn daemon_scenario(
    handler: &Handler,
    hub: &Hub,
    name: &str,
    route: &str,
    request: Value,
    signer_id: &str,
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
            fingerprint: signer_id.to_owned(),
        };
        let encoded = encode_container(record, &signer, signature, Some(payload)).unwrap();
        let expected = Some((key.clone(), encoded.clone()));
        assert_eq!(hub.written(), expected, "{name}");
        case["write"] = json!({"key": key, "value_b64url": URL_SAFE_NO_PAD.encode(encoded)});
    } else {
        assert_eq!(revision(), before, "{name}");
    }
    case
}

pub async fn generate_daemon(
    v1_root: &Path,
    root: &Path,
    tag: &str,
    plan: &str,
) -> BTreeMap<&'static str, Vec<u8>> {
    let v1_cases: Value =
        serde_json::from_slice(&fs::read(v1_root.join("cases.json")).unwrap()).unwrap();
    assert_eq!(v1_cases["tag"], "fleet-setting-publish-v1");
    let mut cases: Vec<Value> = v1_cases["cases"].as_array().unwrap().clone();
    assert_eq!(cases.len(), 13, "v1 case count");

    let sample: Value = serde_json::from_slice(
        &fs::read(
            root.join("../../crates/ck-cingulate/tests/fixtures/subc-fleet-settings-v1")
                .join(plan),
        )
        .unwrap(),
    )
    .unwrap();
    let reply = &sample["reply"];
    assert_eq!(reply["op"], "config.plan");
    let text = |field: &str| {
        reply[field]
            .as_str()
            .unwrap_or_else(|| panic!("fleet-plan.json reply.{field} must be a string"))
    };
    let record_b64url = text("record_b64url").to_owned();
    let payload_b64url = text("payload_b64url").to_owned();
    let subject_key = text("subject_key").to_owned();
    let record_bytes = URL_SAFE_NO_PAD.decode(&record_b64url).unwrap();
    let payload = URL_SAFE_NO_PAD.decode(&payload_b64url).unwrap();
    let record = Record::decode(&record_bytes).expect("fleet-plan.json reply.record_b64url");
    assert_eq!(reply["record"], serde_json::to_value(&record).unwrap());
    let Record::Setting(setting) = &record else {
        panic!("fleet-plan.json reply.record must be a fleet setting");
    };
    let key = bucket_key(&record).unwrap();
    assert_eq!(key, format!("setting.{subject_key}"));

    let approval_key = SigningKey::from_slice(&[7; 32]).unwrap();
    let public_sec1 = approval_key
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    assert_eq!(public_sec1.len(), 65);
    assert_eq!(public_sec1[0], 4);
    let signer_id = fingerprint(&public_sec1);
    let signer = Signer::Device {
        fingerprint: signer_id.clone(),
    };
    // The desktop verifier refuses high-S signatures, so emit the deterministic
    // RFC 6979 signature in low-S form and assert the emitted S stays low.
    let sign = |record: &Record| -> Signature {
        let signature: Signature = approval_key.sign(&signing_input(record, &signer));
        let signature = signature.normalize_s().unwrap_or(signature);
        assert!(
            signature.normalize_s().is_none(),
            "daemon signature S must be low"
        );
        signature
    };

    let mut spki_der = P256_SPKI_PREFIX.to_vec();
    spki_der.extend_from_slice(&public_sec1);

    let previous_payload = br#"{"set":11}"#;
    let previous = Record::Setting(Setting {
        id: setting.supersedes.clone().expect("sample predecessor ID"),
        generation: 1,
        supersedes: None,
        value_digest: format!("{:x}", Sha256::digest(previous_payload)),
        ..setting.clone()
    });
    let previous_bytes = encode_container(
        &previous,
        &signer,
        sign(&previous).to_der().as_bytes(),
        Some(previous_payload),
    )
    .unwrap();

    let handler = Handler::new(Options::default());
    let hub = Arc::new(Hub::default());
    handler.start_records_publisher(hub.clone());
    hub.0.lock().unwrap().entry = Some((
        key.clone(),
        Entry {
            value: previous_bytes,
            revision: 1,
        },
    ));

    let signature = sign(&record).to_der();
    approval_key
        .verifying_key()
        .verify(&signing_input(&record, &signer), &signature)
        .expect("daemon signature must verify");
    let daemon_request = json!({
        "method": "fleet.setting_publish",
        "params": {
            "record_b64url": record_b64url,
            "payload_b64url": payload_b64url,
            "signer": signer_id,
            "signature_b64url": URL_SAFE_NO_PAD.encode(signature.as_bytes()),
        }
    });

    let published = daemon_scenario(
        &handler,
        &hub,
        "daemon-plan-published",
        "desktop",
        daemon_request.clone(),
        &signer_id,
        Some((&record, payload.as_slice(), signature.as_bytes())),
    )
    .await;
    assert_eq!(
        published["reply"],
        json!({"result": {"outcome": "published", "record_id": setting.id}}),
        "daemon-plan-published"
    );
    cases.push(published);

    let retried = daemon_scenario(
        &handler,
        &hub,
        "daemon-plan-identical-retry",
        "desktop",
        daemon_request.clone(),
        &signer_id,
        None,
    )
    .await;
    assert_eq!(
        retried["reply"],
        json!({"result": {"outcome": "published", "record_id": setting.id}}),
        "daemon-plan-identical-retry"
    );
    cases.push(retried);

    let other_payload = br#"{"set":99}"#;
    let other = Record::Setting(Setting {
        id: "b".repeat(32),
        generation: 1,
        supersedes: None,
        value_digest: format!("{:x}", Sha256::digest(other_payload)),
        ..setting.clone()
    });
    assert_ne!(other, record);
    let other_bytes = encode_container(
        &other,
        &signer,
        sign(&other).to_der().as_bytes(),
        Some(other_payload),
    )
    .unwrap();
    let stale_handler = Handler::new(Options::default());
    let stale_hub = Arc::new(Hub::default());
    stale_handler.start_records_publisher(stale_hub.clone());
    stale_hub.0.lock().unwrap().entry = Some((
        key.clone(),
        Entry {
            value: other_bytes,
            revision: 1,
        },
    ));
    let stale = daemon_scenario(
        &stale_handler,
        &stale_hub,
        "daemon-plan-stale",
        "desktop",
        daemon_request,
        &signer_id,
        None,
    )
    .await;
    assert_eq!(
        stale["reply"],
        json!({"result": {"outcome": "stale"}}),
        "daemon-plan-stale"
    );
    cases.push(stale);

    assert_eq!(cases.len(), 16, "daemon case count");
    let mut encoded = serde_json::to_vec_pretty(&json!({"tag":tag,"cases":cases})).unwrap();
    encoded.push(b'\n');
    let pubkey_b64url = URL_SAFE_NO_PAD.encode(&spki_der);
    let mut pubkey_file = pubkey_b64url.into_bytes();
    pubkey_file.push(b'\n');
    let mut files = BTreeMap::from([
        ("README.md", fs::read(root.join("README.md")).unwrap()),
        ("cases.json", encoded),
        ("test-approval-key-spki.b64url", pubkey_file),
    ]);
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS", sums.into_bytes());
    files
}
