//! Replay the vault's recorded replies through Approvals and its daemon route.
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use ck_cingulate::{PermissionsCallError, PermissionsRuntime, Stamp};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{
    consumer::CatalogList,
    test_support::{ModuleHarness, OperatorAnswer},
};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    FrameType, Principal,
};

use super::served_permissions::{self, DurableFixture, Provider, RoutedPermissions, Runtime};

pub fn corpus() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/permissions-entry-row-v1")
}

struct Vault {
    catalog: Runtime,
    cases: Vec<Value>,
    revoked: Mutex<bool>,
    calls: Mutex<Vec<Value>>,
}

#[async_trait]
impl PermissionsRuntime for Vault {
    async fn catalog(&self) -> Result<CatalogList, String> {
        self.catalog.catalog().await
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        assert_eq!(module, "claustrum");
        let mut revoked = self.revoked.lock().unwrap();
        let index = match (method, *revoked) {
            ("permissions.list", false) => 0,
            ("permissions.revoke", false) => 1,
            ("permissions.list", true) => 2,
            ("permissions.revoke", true) => 3,
            _ => panic!("unrecorded call {method}"),
        };
        let case = &self.cases[index];
        assert_eq!(case["request"], json!({"method":method,"params":params}));
        self.calls
            .lock()
            .unwrap()
            .push(json!({"method":method,"params":params}));
        if index == 1 {
            *revoked = true;
        }
        Ok(case["reply"]["result"].clone())
    }
}

async fn run_route(name: &str, bind: subc_client_rs::RouteBindRequest, cases: &[Value]) -> Value {
    let mut provider = Provider::new("claustrum", json!([]));
    provider.display_name = Some("Credential Vault".into());
    let vault = Arc::new(Vault {
        catalog: Runtime::new(vec![provider]),
        cases: cases.to_vec(),
        revoked: Mutex::new(false),
        calls: Mutex::new(vec![]),
    });
    let fixture = DurableFixture::open(vault.clone(), false).await;
    fixture.set_now(1_800_000_001_000);
    let stamp = Stamp::from_bind(&bind);
    let route = json!({"principal":stamp.principal,"harness":stamp.harness,
        "operator_surface":stamp.operator_surface,"operator_app":stamp.operator_app});
    let mut daemon = ModuleHarness::start(
        |_| RoutedPermissions(fixture.handler.clone()),
        [OperatorAnswer::Confirmed, OperatorAnswer::Confirmed],
    )
    .await;
    let handle = daemon.bind_route(bind).await;
    let id = cases[1]["request"]["params"]["id"].clone();
    let mut steps = Vec::new();
    let mut confirm_count = 0;
    for (method, params) in [
        ("permissions.list_all", json!({})),
        ("permissions.revoke", json!({"module":"claustrum","id":id})),
        ("permissions.list_all", json!({})),
        ("permissions.revoke", json!({"module":"claustrum","id":id})),
    ] {
        let corr = daemon
            .send_request(
                handle,
                serde_json::to_vec(&json!({"method":method,"params":params})).unwrap(),
            )
            .await;
        let reply = daemon.read_reply(handle, corr).await;
        assert_eq!(reply.header.ty, FrameType::Response, "{name} {method}");
        let reply: Value = serde_json::from_slice(&reply.body).unwrap();
        let mut step = json!({"method":method,"params":params,"reply":reply["result"]});
        if method == "permissions.revoke" {
            let confirms: Vec<_> = daemon.confirm_requests().collect();
            assert_eq!(confirms.len(), confirm_count + 1);
            let confirm_corr = confirms[confirm_count].0;
            confirm_count += 1;
            let frame = daemon
                .observed_frames()
                .iter()
                .find(|frame| {
                    frame.header.channel == 0
                        && frame.header.ty == FrameType::Request
                        && frame.header.corr == confirm_corr
                })
                .unwrap();
            step["operator_confirm"] = serde_json::from_slice(&frame.body).unwrap();
        } else {
            let index = if steps.is_empty() { 0 } else { 2 };
            let expected = &cases[index]["reply"]["result"]["grants"];
            assert_eq!(
                &step["reply"]["modules"][0]["grants"], expected,
                "{name}: served rows differ from recorded vault rows"
            );
        }
        steps.push(step);
    }
    daemon.shutdown().await;
    assert_eq!(steps[1]["reply"]["outcome"], "revoked");
    assert_eq!(steps[3]["reply"]["outcome"], "already_gone");
    let calls = vault.calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 6);
    json!({"route":route,"now_ms":1_800_000_001_000_i64,"daemon_answer":"confirmed",
        "steps":steps,"provider_calls":calls})
}

pub async fn generate() -> BTreeMap<&'static str, Vec<u8>> {
    let bytes = fs::read(corpus().join("inputs/cases.json")).unwrap();
    assert_eq!(
        format!("{:x}", Sha256::digest(&bytes)),
        "f9c24e3f9fa14ec6a536769a2e587a5bfff36dd68630a4cb56067548bcb66fe3"
    );
    let input: Value = serde_json::from_slice(&bytes).unwrap();
    let cases = input["cases"].as_array().unwrap();
    let local = served_permissions::bind(Principal::Direct, "local-desktop").with_peer(
        RouteBindPeer::new().with_operator_app(Some(OperatorApp::new("alfonso-desktop", 5))),
    );
    let paired = served_permissions::bind(
        Principal::Reserved {
            module_id: "callosum".into(),
        },
        "fed-app:fedcba9876543210fedcba9876543210",
    );
    let sample = json!({"local-desktop":run_route("local-desktop", local, cases).await,
        "paired-desktop":run_route("paired-desktop", paired, cases).await});
    let mut output = serde_json::to_vec_pretty(&sample).unwrap();
    output.push(b'\n');
    let mut files = BTreeMap::from([
        ("README.md", fs::read(corpus().join("README.md")).unwrap()),
        ("cases.json", output),
    ]);
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS", sums.into_bytes());
    files
}
