//! How a module reads and closes, on its own route, the cards it filed for its
//! sessions. Each file is one scenario on one scratch store.

use std::fs;

use ck_cingulate::{Clock, Stamp};
use serde_json::{json, Value};
use subc_client_rs::{RouteBindRequest, RouteHandle};
use subc_protocol::{scope::ScopeKind, BindIdentity, RouteTarget};

use crate::support::{self, answer_routes, worker, Fixture};

pub const CORPUS: &str = "consent-own-cards-v1";

/// 2027-01-13, 08:00 UTC.
const START: i64 = 1_799_827_200_000;
const MINUTE: i64 = 60_000;

fn own_route(module: &str) -> Stamp {
    let target = RouteTarget::ManagementSurface {
        module_id: ck_cingulate::MODULE_ID.into(),
    };
    let route = RouteHandle::detached(1, 1);
    let identity = BindIdentity::new(module, "sample-session");
    Stamp::from_bind(
        &RouteBindRequest::new(route, target, identity).with_principal(worker::principal(module)),
    )
}

fn route(name: &str) -> Stamp {
    match name {
        "session" => worker::stamp("cerebellum", ScopeKind::Head),
        "module" => own_route("cerebellum"),
        "other_module" => own_route("plexus"),
        "phone" => Stamp::from_bind(&answer_routes::phone_bind()),
        other => panic!("no route {other}"),
    }
}

fn card() -> Value {
    let path = support::corpus("elicitation-request-v1").join("valid/app-grant-once.json");
    let mut card: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    card["options"][0] = json!({"id": "allow_always", "label": "Always allow", "effect": "grant"});
    card.as_object_mut().unwrap().remove("expires_in_ms");
    card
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

    /// File a card for a session whose call then ends without an answer.
    async fn unanswered(&mut self) -> String {
        let reply = self
            .call(
                "the module files a card for a session",
                "session",
                "consent.request",
                card(),
            )
            .await;
        let id = reply["result"]["elicitation_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let params = json!({"elicitation_id": id});
        self.call(
            "the call ends without an answer",
            "session",
            "consent.detach",
            params,
        )
        .await;
        id
    }

    fn finish(self, name: &str) -> (String, Vec<u8>) {
        let file = json!({"case": name, "steps": self.steps});
        let mut bytes = serde_json::to_vec_pretty(&file).unwrap();
        bytes.push(b'\n');
        (format!("{name}.json"), bytes)
    }
}

async fn late_yes() -> (String, Vec<u8>) {
    let mut scene = Scene::start().await;
    let id = scene.unanswered().await;
    let answer = json!({"elicitationId": id, "choiceId": "allow_always"});
    scene
        .call(
            "the person answers later",
            "phone",
            "consent.answer",
            answer,
        )
        .await;
    let since = json!({"since": 0, "all_scopes": true});
    let page = scene
        .call(
            "the module reads it without a session",
            "module",
            "consent.answers",
            since,
        )
        .await;
    let cursor = page["result"]["cursor"].clone();
    scene
        .call(
            "the module has saved it",
            "module",
            "consent.ack",
            json!({"cursor": cursor, "all_scopes": true}),
        )
        .await;
    scene
        .call(
            "nothing is left",
            "module",
            "consent.answers",
            json!({"since": cursor, "all_scopes": true}),
        )
        .await;
    scene.finish("late-yes")
}

async fn by_id() -> (String, Vec<u8>) {
    let mut scene = Scene::start().await;
    let id = scene.unanswered().await;
    let card = json!({"elicitation_id": id});
    scene
        .call(
            "the module looks up the card",
            "module",
            "consent.get",
            card.clone(),
        )
        .await;
    scene
        .call(
            "the module takes the card back",
            "module",
            "consent.withdraw",
            card,
        )
        .await;
    scene.finish("by-id")
}

async fn limits() -> (String, Vec<u8>) {
    let mut scene = Scene::start().await;
    let id = scene.unanswered().await;
    let card = json!({"elicitation_id": id});
    let answer = json!({"elicitationId": id, "choiceId": "allow_always"});
    scene
        .call(
            "the person answers later",
            "phone",
            "consent.answer",
            answer,
        )
        .await;
    for (story, on, method, params) in [
        (
            "without all_scopes only cards filed on this route",
            "module",
            "consent.answers",
            json!({"since": 0}),
        ),
        (
            "a session can't read for the others",
            "session",
            "consent.answers",
            json!({"since": 0, "all_scopes": true}),
        ),
        (
            "only true is allowed",
            "module",
            "consent.answers",
            json!({"since": 0, "all_scopes": false}),
        ),
        (
            "another module's answers",
            "other_module",
            "consent.answers",
            json!({"since": 0, "all_scopes": true}),
        ),
        (
            "another module's card",
            "other_module",
            "consent.get",
            card.clone(),
        ),
        (
            "waiting needs the session's route",
            "module",
            "consent.await",
            json!({"elicitation_id": id, "timeout_ms": 0}),
        ),
    ] {
        scene.call(story, on, method, params).await;
    }
    scene.finish("limits")
}

/// Without the README and the checksums.
pub async fn generate() -> Vec<(String, Vec<u8>)> {
    vec![late_yes().await, by_id().await, limits().await]
}
