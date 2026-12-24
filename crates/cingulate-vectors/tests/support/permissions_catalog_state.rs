//! The Permissions page while the daemon's module list lacks modules, recorded
//! from the real handler.
#![allow(dead_code)]

use std::{collections::BTreeMap, fs, path::PathBuf, sync::Arc};

use ck_cingulate::Stamp;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{
    deny_revoke::routes,
    served_permissions::{call, row, DurableFixture, Provider, Runtime},
};

const LIST: &str = "permissions.list_all";
pub const FEATURE: &str = "permissions-catalog-state";

pub fn corpus() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/permissions-catalog-state-v1")
}

/// A daemon whose list has these modules, each with one permission.
fn runtime(modules: &[&str], complete: bool) -> Arc<Runtime> {
    let providers = modules
        .iter()
        .map(|module| {
            let grants = json!([row(module, &format!("{module}-1"), "agent-alf")]);
            Provider::new(module, grants)
        })
        .collect();
    let mut runtime = Runtime::new(providers);
    runtime.catalog_complete = Some(complete);
    Arc::new(runtime)
}

/// Read the page on one route while the daemon's list goes from `modules` and
/// incomplete to all modules and complete.
async fn sequence(stamp: &Stamp, modules: &[&str]) -> Value {
    let fixture = DurableFixture::open(runtime(modules, false), false).await;
    let with_feature = json!({"clientFeatures":[FEATURE]});
    let mut steps = Vec::new();
    let mut version = Value::Null;
    for (name, params, complete) in [
        ("missing", with_feature.clone(), false),
        ("missing-unchanged", with_feature.clone(), false),
        ("missing-without-the-feature", json!({}), false),
        ("complete", with_feature, true),
    ] {
        let mut params = params;
        if name == "missing-unchanged" {
            params["since_version"] = version.clone();
        }
        let all = ["cerebellum", "plexus"];
        let listed = if complete { &all[..] } else { modules };
        fixture
            .handler
            .set_permissions_runtime(runtime(listed, complete));
        let reply = call(&fixture.handler, stamp, LIST, params.clone())
            .await
            .unwrap();
        version = reply["version"].clone();
        steps.push(
            json!({"step":name,"method":LIST,"params":params,"reply":reply,
            "catalog":{"catalog_complete":complete,"modules":listed}}),
        );
    }
    json!(steps)
}

pub async fn cases() -> Value {
    let mut cases = serde_json::Map::new();
    for (route, bind) in routes().into_iter().filter(|(route, _)| *route != "ck") {
        let stamp = Stamp::from_bind(&bind);
        for (name, modules) in [("one-module", &["cerebellum"][..]), ("no-module", &[])] {
            cases.insert(format!("{name}-{route}"), sequence(&stamp, modules).await);
        }
    }
    json!({"feature":FEATURE,"cases":cases})
}

pub async fn generate() -> BTreeMap<&'static str, Vec<u8>> {
    let mut cases = serde_json::to_vec_pretty(&cases().await).unwrap();
    cases.push(b'\n');
    let mut files = BTreeMap::from([
        ("README.md", fs::read(corpus().join("README.md")).unwrap()),
        ("cases.json", cases),
    ]);
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS", sums.into_bytes());
    files
}
