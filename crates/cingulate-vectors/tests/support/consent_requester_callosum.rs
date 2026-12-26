//! A question from Connected Devices: may a computer that is back in the account use the
//! permissions for all computers, although the others couldn't be asked? Each file is one
//! scenario on one scratch store.

use ck_cingulate::{Clock, Stamp};
use serde_json::{json, Value};
use subc_client_rs::{RouteBindRequest, RouteHandle};
use subc_protocol::{BindIdentity, RouteTarget};

use crate::support::{answer_routes, worker, Fixture};

pub const CORPUS: &str = "consent-requester-callosum-v1";

/// 2026-12-26, 19:00 UTC.
const START: i64 = 1_798_311_600_000;
const MINUTE: i64 = 60_000;
const RETURN: &str = "0123456789abcdef0123456789abcdef";

fn filing() -> Value {
    json!({
        "kind": "consent",
        "title": "Use the permissions for all your computers again?",
        "prompt": "Let Fonsos on Studio use what you allowed on all your computers?",
        "target": {"kind": "computer", "label": "Studio"},
        "facts": [
            {"label": "This computer", "value": "Studio, back in your account since 26 December"},
            {"label": "Couldn't reach", "value": "Laptop, Server"},
            {"label": "What can happen", "value": "What you took away on another computer meanwhile is allowed on Studio again until that computer is on"}
        ],
        "options": [
            {"id": "use", "label": "Use them now", "effect": "grant", "detail": "Fonsos on Studio stop asking for what you allowed on all your computers"},
            {"id": "wait", "label": "Wait for the others", "effect": "decline", "detail": "Fonsos on Studio ask you each time until then"}
        ],
        "default": "wait",
        "no_answer": "Fonsos on Studio go on asking you each time until another of your computers is on.",
        "urgency": "normal",
        "on_expiry": "deny",
        "late_execution": "execute",
        "material_damage": true,
        "require_presence": true,
        "scope": {"operation": "shared_permissions.use"},
        "dedup_key": RETURN,
        "binding": {"computer": "fedcba9876543210fedcba9876543210", "request": RETURN}
    })
}

fn connected_devices(harness: &str) -> Stamp {
    let target = RouteTarget::ManagementSurface {
        module_id: ck_cingulate::MODULE_ID.into(),
    };
    let identity = BindIdentity::new(harness, "sample-session");
    Stamp::from_bind(
        &RouteBindRequest::new(RouteHandle::detached(1, 1), target, identity)
            .with_principal(worker::principal("callosum")),
    )
}

fn route(name: &str) -> Stamp {
    match name {
        "module" => connected_devices("callosum"),
        "module_for_a_phone" => connected_devices(&format!("fed-phone:{}", answer_routes::DEVICE)),
        "phone" => Stamp::from_bind(&answer_routes::phone_bind()),
        "desktop" => Stamp::from_bind(&answer_routes::local_bind()),
        other => panic!("no route {other}"),
    }
}

struct Scene {
    f: Fixture,
    steps: Vec<Value>,
}

impl Scene {
    async fn start() -> Self {
        let f = Fixture::open(None).await;
        f.clock.set(START);
        let steps = Vec::new();
        Self { f, steps }
    }

    /// Record one call, a minute after the one before.
    async fn call(&mut self, on: &str, method: &str, params: Value) -> Value {
        self.f.clock.set(self.f.clock.now_ms() + MINUTE);
        let reply = match self.f.call(&route(on), method, params.clone()).await {
            Ok(result) => json!({ "result": result }),
            Err(error) => error,
        };
        self.steps.push(json!({
            "route": on,
            "clockMs": self.f.clock.now_ms(),
            "request": {"method": method, "params": params},
            "reply": reply,
        }));
        reply
    }

    async fn file(&mut self) -> String {
        let reply = self.call("module", "consent.request", filing()).await;
        reply["result"]["elicitation_id"].as_str().unwrap().into()
    }

    fn finish(self, name: &str) -> (String, Vec<u8>) {
        pretty(name, &json!({"case": name, "steps": self.steps}))
    }
}

fn pretty(name: &str, value: &Value) -> (String, Vec<u8>) {
    let mut bytes = serde_json::to_vec_pretty(value).unwrap();
    bytes.push(b'\n');
    (format!("{name}.json"), bytes)
}

async fn yes() -> (String, Vec<u8>) {
    let mut scene = Scene::start().await;
    let id = scene.file().await;
    // The module started again and files the same.
    scene.file().await;
    for app in ["phone", "desktop"] {
        let card = json!({"elicitationId": id});
        scene.call(app, "consent.get", card).await;
    }
    let mut answer = json!({"elicitationId": id, "choiceId": "use"});
    scene.call("phone", "consent.answer", answer.clone()).await;
    answer["userPresence"] = json!("verified");
    scene.call("phone", "consent.answer", answer).await;
    let by_key = json!({"dedup_key": RETURN});
    scene.call("module", "consent.get", by_key).await;
    scene.finish("yes")
}

async fn no() -> (String, Vec<u8>) {
    let mut scene = Scene::start().await;
    let id = scene.file().await;
    let answer = json!({"elicitationId": id, "choiceId": "wait"});
    scene.call("phone", "consent.answer", answer).await;
    let card = json!({"elicitation_id": id});
    scene.call("module", "consent.get", card).await;
    scene.finish("no")
}

async fn withdrawn() -> (String, Vec<u8>) {
    let mut scene = Scene::start().await;
    scene.file().await;
    let by_key = json!({"dedup_key": RETURN});
    let found = scene.call("module", "consent.get", by_key).await;
    let id = found["result"]["elicitation_id"].clone();
    let card = json!({"elicitation_id": id});
    scene.call("module", "consent.withdraw", card).await;
    let card = json!({"elicitationId": id});
    scene.call("phone", "consent.get", card).await;
    scene.finish("withdrawn")
}

async fn refused() -> (String, Vec<u8>) {
    let mut scene = Scene::start().await;
    let mut unchecked = filing();
    unchecked
        .as_object_mut()
        .unwrap()
        .remove("require_presence");
    scene.call("module", "consent.request", unchecked).await;
    scene
        .call("module_for_a_phone", "consent.request", filing())
        .await;
    scene.finish("refused")
}

/// Without the README and the checksums.
pub async fn generate() -> Vec<(String, Vec<u8>)> {
    vec![
        pretty("filing", &filing()),
        yes().await,
        no().await,
        withdrawn().await,
        refused().await,
    ]
}
