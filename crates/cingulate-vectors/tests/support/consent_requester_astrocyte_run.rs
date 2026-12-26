//! The Spending Tracker's cards for one expensive step and for the steps of a run, as a
//! phone reads and answers them. All three cards lie in one scratch store.

use std::{collections::BTreeMap, fs};

use ck_cingulate::{Handler, Stamp};
use serde_json::{json, Value};
use subc_client_rs::HandlerOutcome;

use crate::support::{self, answer_routes, stamp, Fixture, ANSWERED};

pub const CORPUS: &str = "consent-requester-astrocyte-run-v1";

/// The card, the option that the person chooses, and what the history calls it.
pub const CARDS: [(&str, &str, &str); 3] = [
    ("once", "allow_once", "Allowed once"),
    ("over", "allow_run", "Allowed for this run"),
    ("remaining", "deny", "Not allowed"),
];

struct Recording {
    handler: Handler,
    files: BTreeMap<String, Vec<u8>>,
}

impl Recording {
    /// Record one call through the real handler with the exact bytes of its reply.
    async fn call(&mut self, route: &Stamp, name: &str, request: &Value) -> Value {
        let request = serde_json::to_vec(request).unwrap();
        let outcome = self.handler.handle_stamped(route, &request).await;
        let HandlerOutcome::Response(reply) = outcome else {
            panic!("{name}: {outcome:?}");
        };
        let value: Value = serde_json::from_slice(&reply).unwrap();
        self.files.insert(format!("{name}-request.json"), request);
        self.files.insert(format!("{name}-reply.json"), reply);
        value["result"].clone()
    }
}

/// Without the README and the checksums. The three filings come from the Spending
/// Tracker, so they are read from the folder.
pub async fn generate() -> Vec<(String, Vec<u8>)> {
    let f = Fixture::open(None).await;
    let tracker = stamp("reserved:astrocyte");
    let phone = Stamp::from_bind(&answer_routes::phone_bind());
    let mut recording = Recording {
        handler: f.handler.clone(),
        files: BTreeMap::new(),
    };
    let mut ids = Vec::new();
    for (card, _, _) in CARDS {
        let name = format!("filing-{card}.json");
        let filing = fs::read(support::corpus(CORPUS).join(&name)).unwrap();
        let request = serde_json::from_slice(&filing).unwrap();
        let filed = recording
            .call(&tracker, &format!("{card}-filing"), &request)
            .await;
        ids.push(filed["elicitation_id"].clone());
        recording.files.insert(name, filing);
    }
    let list = json!({"method": "consent.list_pending", "params": {}});
    recording.call(&phone, "phone-list", &list).await;
    for (id, (card, choice, _)) in ids.iter().zip(CARDS) {
        let get = json!({"method": "consent.get", "params": {"elicitationId": id}});
        let name = format!("{card}-phone-get");
        recording.call(&phone, &name, &get).await;

        f.clock.set(ANSWERED);
        let mut answer = json!({
            "method": "consent.answer",
            "params": {"elicitationId": id, "choiceId": choice},
        });
        if choice != "deny" {
            let name = format!("{card}-phone-answer-without-check");
            recording.call(&phone, &name, &answer).await;
            answer["params"]["userPresence"] = json!("verified");
        }
        let name = format!("{card}-phone-answer");
        recording.call(&phone, &name, &answer).await;

        let get = json!({"method": "consent.get", "params": {"elicitation_id": id}});
        let name = format!("{card}-requester-get");
        recording.call(&tracker, &name, &get).await;
    }
    let history = json!({"method": "consent.history", "params": {}});
    recording.call(&phone, "phone-history", &history).await;
    recording.files.into_iter().collect()
}
