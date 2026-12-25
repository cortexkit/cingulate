//! Several shared settings that a device signs once.

use std::{collections::BTreeMap, sync::Arc};

use ck_cingulate::{Handler, Options};
use cortexkit_fleet_records::{verify, Context, Kind, Record, Setting, SettingSubject};
use serde_json::{json, Value};

use crate::{
    fleet_setting_publish::{served, Hub},
    list_signature::{digest, encode, files, Device},
};

pub const CORPUS: &str = "fleet-setting-list-v1";
const NOW: u64 = 1_800_000_000_000;

/// A setting with its payload. The second in the list replaces an older value.
fn settings() -> Vec<(&'static str, Record, Vec<u8>)> {
    [
        ("browser-check", r#"{"set":true}"#),
        ("mail-check", r#"{"clear":true}"#),
        ("notes-limit", r#"{"set":25}"#),
    ]
    .into_iter()
    .zip(1..)
    .map(|((key, payload), n)| {
        let replaces = key == "mail-check";
        let record = Record::Setting(Setting {
            id: format!("{n:032x}"),
            fleet_id: "1".repeat(32),
            issuer: "subc".into(),
            subject: SettingSubject {
                guard: "example".into(),
                key: key.into(),
            },
            value_digest: digest(payload.as_bytes()),
            supersedes: replaces.then(|| "f".repeat(32)),
            generation: if replaces { 2 } else { 1 },
            issued_at_ms: NOW,
        });
        (key, record, payload.as_bytes().to_vec())
    })
    .collect()
}

/// Publish on a hub of its own, which shows that no setting needs another one of
/// the list.
async fn case(name: &str, route: &str, params: Value) -> (Value, Option<Vec<u8>>) {
    let handler = Handler::new(Options::default());
    let hub = Arc::new(Hub::default());
    handler.start_records_publisher(hub.clone());
    let request = json!({"method": "fleet.setting_publish", "params": params});
    let reply = served(&handler, route, &request).await;
    let mut case = json!({"name": name, "route": route, "request": request, "reply": reply});
    let written = hub.written();
    if let Some((key, value)) = &written {
        case["write"] = json!({"key": key, "value_b64url": encode(value)});
    }
    (case, written.map(|(_, value)| value))
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let settings = settings();
    let things: Vec<_> = (settings.iter())
        .map(|(key, record, _)| ((*key).to_owned(), record.canonical_digest().unwrap()))
        .collect();
    let digests: Vec<_> = things.iter().map(|(_, digest)| digest.clone()).collect();
    let mut signing = json!({});
    let mut cases = vec![];
    for (device_name, device, route) in [
        ("phone", Device::p256(7), "paired_phone"),
        ("windows_desktop", Device::rsa(), "desktop"),
    ] {
        signing[device_name] = device.signing_input(&things);
        let list = device.sign_list(&digests);
        for (key, record, payload) in &settings {
            let mut params = list.clone();
            params["record_b64url"] = json!(encode(&record.canonical_bytes().unwrap()));
            params["payload_b64url"] = json!(encode(payload));
            let name = format!("{device_name}/{key}");
            let (recorded, written) = case(&name, route, params.clone()).await;
            cases.push(recorded);
            if *key == "mail-check" {
                assert_eq!(written, None, "nothing of this setting is on the hub");
                continue;
            }
            let written = written.expect("a published setting");
            let context = Context {
                expected_kinds: &[Kind::Setting],
                fleet_id: &"1".repeat(32),
                machine_id: &"3".repeat(32),
                now_ms: NOW,
                keys: &device,
                first_apply: true,
            };
            let verified = verify(&written, &context).expect("every setting verifies alone");
            assert_eq!(verified.record, *record);
            assert_eq!(json!(verified.digests), list["digests"]);
            assert_eq!(verified.payload.as_ref(), Some(payload));
            if device_name != "phone" || *key != "browser-check" {
                continue;
            }
            let own = json!(record.canonical_digest().unwrap());
            let sorted = list["digests"].as_array().unwrap();
            let others: Vec<_> = sorted.iter().filter(|digest| **digest != own).collect();
            let reversed: Vec<_> = sorted.iter().rev().collect();
            for (what, digests) in [
                ("own_digest_missing", json!(others)),
                ("not_ascending", json!(reversed)),
                ("one_digest", json!([own])),
                ("repeated_digest", json!([own, own])),
            ] {
                let mut refused = params.clone();
                refused["digests"] = digests;
                let (recorded, written) = case(what, route, refused).await;
                assert_eq!(
                    recorded["reply"]["error"]["code"],
                    "elicitation_invalid_request"
                );
                assert_eq!(written, None, "{what}");
                cases.push(recorded);
            }
        }
    }
    let cases = json!({"tag": CORPUS, "signing": signing, "cases": cases});
    files(CORPUS, BTreeMap::from([("cases.json".into(), cases)]))
}
