//! What a module hears from `consent.app_features`. Each file is one scenario on
//! one scratch store: apps read the open cards through the real handler, and the
//! Credential Vault asks what they can show.

use std::{
    collections::BTreeMap,
    fs,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use ck_cingulate::{
    Clock, Handler, Options, PermissionsCallError, PermissionsCatalog, PermissionsRuntime, Stamp,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{HandlerOutcome, RouteBindRequest, RouteHandle};
use subc_protocol::{scope::ScopeKind, BindIdentity, Principal, RouteTarget};

use crate::support::{self, answer_routes, worker, Fixture};

pub const CORPUS: &str = "consent-app-features-v1";
const QUERY: &str = "consent.app_features";
const LIST: &str = "consent.list_pending";

/// 2027-01-13, 08:00 UTC.
const START: i64 = 1_799_827_200_000;
const MINUTE: i64 = 60_000;

const PHONE: &str = answer_routes::DEVICE;
const LAPTOP: &str = "22222222222222222222222222222222";

const OLDER: &[&str] = &["grant-card", "grant-card-groups"];
const NEWER: &[&str] = &["grant-card", "grant-card-groups", "grant-card-alternatives"];

/// The devices that Connected Devices has paired now.
#[derive(Clone)]
struct Paired(Arc<Mutex<Vec<&'static str>>>);

#[async_trait]
impl PermissionsRuntime for Paired {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        Err("not needed for the features of apps".into())
    }
    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        assert_eq!((module, method), ("callosum", "callosum.device_names"));
        let asked = params["fingerprints"].as_array().unwrap();
        let paired = self.0.lock().unwrap();
        let names: serde_json::Map<_, _> = paired
            .iter()
            .filter(|id| asked.contains(&json!(id)))
            .map(|id| ((*id).to_owned(), json!({"name":"Zoe's device"})))
            .collect();
        Ok(json!({ "names": names }))
    }
}

fn bind(harness: &str, principal: Principal) -> Stamp {
    let target = RouteTarget::ManagementSurface {
        module_id: ck_cingulate::MODULE_ID.into(),
    };
    let identity = BindIdentity::new(harness, "sample-session");
    let route = RouteHandle::detached(1, 1);
    Stamp::from_bind(&RouteBindRequest::new(route, target, identity).with_principal(principal))
}

fn route(name: &str) -> Stamp {
    match name {
        "module" => bind("vault", worker::principal("claustrum")),
        "desktop" => Stamp::from_bind(&answer_routes::local_bind()),
        "phone" => Stamp::from_bind(&answer_routes::phone_bind()),
        "other_computer" => bind(&format!("fed-app:{LAPTOP}"), worker::principal("callosum")),
        "session_of_a_fonso" => worker::stamp("aft", ScopeKind::Head),
        "local_program" => bind("terminal", Principal::Direct),
        other => panic!("no route {other}"),
    }
}

struct Scene {
    f: Fixture,
    paired: Paired,
    steps: Vec<Value>,
}

impl Scene {
    async fn start() -> Self {
        let f = Fixture::open(None).await;
        f.clock.set(START);
        let paired = Paired(Arc::new(Mutex::new(vec![PHONE, LAPTOP])));
        f.handler.set_permissions_runtime(Arc::new(paired.clone()));
        Self {
            f,
            paired,
            steps: Vec::new(),
        }
    }

    /// Record one call, a minute after the one before.
    async fn call(&mut self, story: &str, on: &str, method: &str, params: Value) -> Value {
        self.f.clock.set(self.f.clock.now_ms() + MINUTE);
        let reply = match self.f.call(&route(on), method, params.clone()).await {
            Ok(result) => json!({ "result": result }),
            Err(error) => error,
        };
        self.steps.push(json!({
            "story": story,
            "route": on,
            "clockMs": self.f.clock.now_ms(),
            "request": {"method": method, "params": params},
            "reply": reply,
        }));
        reply
    }

    async fn looks(&mut self, on: &str, features: &[&str]) {
        let params = json!({"clientFeatures": features});
        self.call("an app reads the open cards", on, LIST, params)
            .await;
    }

    async fn asks(&mut self, story: &str) {
        let params = json!({"features": ["grant-card", "grant-card-alternatives"]});
        self.call(story, "module", QUERY, params).await;
    }

    fn finish(self, case: &str) -> Value {
        json!({"case": case, "steps": self.steps})
    }
}

async fn nobody_yet() -> Value {
    let mut scene = Scene::start().await;
    scene.asks("nobody yet").await;
    scene.finish("nobody-yet")
}

async fn desktop_alone() -> Value {
    let mut scene = Scene::start().await;
    scene.looks("desktop", NEWER).await;
    scene.asks("Alfonso alone").await;
    scene.finish("desktop-alone")
}

async fn phone_updated() -> Value {
    let mut scene = Scene::start().await;
    scene.looks("desktop", NEWER).await;
    scene.looks("phone", OLDER).await;
    scene.asks("the phone lacks a feature").await;
    scene.looks("phone", NEWER).await;
    scene.asks("after the phone was updated").await;
    scene.finish("phone-updated")
}

async fn phone_unpaired() -> Value {
    let mut scene = Scene::start().await;
    scene.looks("phone", OLDER).await;
    scene.looks("other_computer", NEWER).await;
    scene.looks("desktop", NEWER).await;
    scene.asks("three apps").await;
    scene.paired.0.lock().unwrap().retain(|id| *id != PHONE);
    scene.asks("after the phone was unpaired").await;
    scene.finish("phone-unpaired")
}

async fn refusals() -> Value {
    let mut scene = Scene::start().await;
    let too_many: Vec<_> = (1..=33).map(|n| format!("feature-{n}")).collect();
    for params in [
        json!({}),
        json!({"features": []}),
        json!({"features": too_many}),
        json!({"features": ["grant-card", "grant-card"]}),
        json!({"features": [""]}),
        json!({"features": ["x".repeat(65)]}),
        json!({"features": "grant-card"}),
        json!({"features": ["grant-card"], "kind": "phone"}),
    ] {
        scene
            .call("a wrong parameter", "module", QUERY, params)
            .await;
    }
    let params = json!({"features": ["grant-card"]});
    for on in ["desktop", "phone", "session_of_a_fonso", "local_program"] {
        scene
            .call("not a module on its own route", on, QUERY, params.clone())
            .await;
    }

    let stopped = Handler::new(Options {
        clock: scene.f.clock.clone(),
        sweep_timer: false,
        ..Options::default()
    });
    let request = json!({"method": QUERY, "params": params});
    let bytes = serde_json::to_vec(&request).unwrap();
    let reply = match stopped.handle_stamped(&route("module"), &bytes).await {
        // Keep only the code and message in these samples; the frame can also have a detail.
        HandlerOutcome::Error { code, message }
        | HandlerOutcome::ErrorWithDetail { code, message, .. } => {
            json!({"code": code, "message": message})
        }
        other => panic!("answered without a store: {other:?}"),
    };
    scene.steps.push(json!({
        "story": "Approvals can't open its database",
        "route": "module",
        "clockMs": scene.f.clock.now_ms(),
        "request": request,
        "reply": reply,
    }));
    scene.finish("refusals")
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    for scenario in [
        nobody_yet().await,
        desktop_alone().await,
        phone_updated().await,
        phone_unpaired().await,
        refusals().await,
    ] {
        let mut bytes = serde_json::to_vec_pretty(&scenario).unwrap();
        bytes.push(b'\n');
        files.insert(
            format!("{}.json", scenario["case"].as_str().unwrap()),
            bytes,
        );
    }
    files.insert(
        "README.md".into(),
        fs::read(support::corpus(CORPUS).join("README.md")).unwrap(),
    );
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    files
}
