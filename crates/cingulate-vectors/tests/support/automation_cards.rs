//! The cards of the module that runs automations, as it files them and as the apps get them.

use std::collections::BTreeMap;

use ck_cingulate::Stamp;
use serde_json::{json, Value};

use crate::{
    flow_card_structure,
    list_signature::files,
    support::{answer_routes, stamp, worker, Fixture, NOW},
};

pub const CORPUS: &str = "automation-cards-v1";

pub const CARDS: [(&str, &str); 15] = [
    (
        "moved",
        include_str!("../fixtures/automation-cards-local-time-v1/moved.json"),
    ),
    (
        "reconcile",
        include_str!("../fixtures/automation-cards-local-time-v1/decision-reconcile-request.json"),
    ),
    (
        "reconcile-once",
        include_str!(
            "../fixtures/automation-cards-local-time-v1/decision-reconcile-once-request.json"
        ),
    ),
    (
        "reenable",
        include_str!("../fixtures/automation-cards-local-time-v1/decision-reenable-request.json"),
    ),
    (
        "grant-lost",
        include_str!("../fixtures/automation-cards-local-time-v1/decision-grant-lost-request.json"),
    ),
    (
        "resume-file",
        include_str!("../fixtures/automation-resume-v1/decision-resume-file-request.json"),
    ),
    (
        "resume-file-changed-condition",
        include_str!(
            "../fixtures/automation-resume-v1/decision-resume-file-changed-condition-request.json"
        ),
    ),
    (
        "resume-git-long-note",
        include_str!("../fixtures/automation-resume-v1/decision-resume-git-long-note-request.json"),
    ),
    (
        "resume-github",
        include_str!("../fixtures/automation-resume-v1/decision-resume-github-request.json"),
    ),
    (
        "install-agent",
        include_str!("../fixtures/automation-works-for-v1/works-for-agent.json"),
    ),
    (
        "install-workspace",
        include_str!("../fixtures/automation-works-for-v1/works-for-workspace.json"),
    ),
    (
        "install-everyone",
        include_str!("../fixtures/automation-works-for-v1/works-for-everyone.json"),
    ),
    (
        "install-operator",
        include_str!("../fixtures/automation-works-for-v1/operator-recipient.json"),
    ),
    (
        "install-moved",
        include_str!("../fixtures/automation-works-for-v1/moved.json"),
    ),
    (
        "install-removed",
        include_str!("../fixtures/automation-works-for-v1/removed.json"),
    ),
];

/// The filed card and who files it. An installation is recorded as a whole call of a
/// Fonso, a decision as its parameters alone.
pub fn filing(recorded: &str) -> (Value, Stamp) {
    let mut recorded: Value = serde_json::from_str(recorded).unwrap();
    if recorded.get("params").is_none() {
        return (recorded, stamp("reserved:basal"));
    }
    let bind = flow_card_structure::bind("sample-flow-runner");
    let bind = bind.with_principal(worker::principal("basal"));
    (recorded["params"].take(), Stamp::from_bind(&bind))
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let mut cases = BTreeMap::new();
    for (name, recorded) in CARDS {
        let (filing, filer) = filing(recorded);
        let f = Fixture::open(None).await;
        let id = f.request(&filer, filing.clone()).await;
        let read = json!({"elicitationId":id});
        let phone = Stamp::from_bind(&answer_routes::phone_bind());
        cases.insert(
            name,
            json!({
                "filing": filing,
                "phone": f.ok(&phone, "consent.get", read.clone()).await,
                "desktop": f.ok(&flow_card_structure::desktop(), "consent.get", read).await,
            }),
        );
    }
    files(
        CORPUS,
        BTreeMap::from([("cards.json".into(), json!({"now_ms":NOW, "cases":cases}))]),
    )
}
