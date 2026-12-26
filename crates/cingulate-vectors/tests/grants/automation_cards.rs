//! Files the automation cards of a recording and answers them as an app does.

use crate::{
    flow_card_structure,
    support::{stamp, worker, Fixture},
};
use ck_cingulate::Stamp;
use serde_json::{json, Value};

const CARDS: [(&str, &str); 5] = [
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
];

#[tokio::test]
async fn an_app_gets_the_texts_of_an_automation_card_as_filed_and_answers_it() {
    for (name, recorded) in CARDS {
        let recorded: Value = serde_json::from_str(recorded).unwrap();
        let (filing, filer) = if name == "moved" {
            let bind = flow_card_structure::bind("sample-flow-runner");
            let bind = bind.with_principal(worker::principal("basal"));
            (recorded["params"].clone(), Stamp::from_bind(&bind))
        } else {
            (recorded, stamp("reserved:basal"))
        };
        let grant = (filing["options"].as_array().unwrap().iter())
            .find(|option| option["effect"] != "decline")
            .unwrap()["id"]
            .clone();
        for app in [
            flow_card_structure::phone_stamp(),
            flow_card_structure::desktop(),
        ] {
            for choice in [filing["default"].clone(), grant.clone()] {
                let f = Fixture::open(None).await;
                let id = f.request(&filer, filing.clone()).await;
                let card = f.ok(&app, "consent.get", json!({"elicitationId":id})).await;
                for (served, filed) in [
                    ("title", "title"),
                    ("prompt", "prompt"),
                    ("facts", "facts"),
                    ("noAnswer", "no_answer"),
                    ("flowDecision", "flow_decision"),
                ] {
                    assert_eq!(card.get(served), filing.get(filed), "{name}: {served}");
                }
                if name == "moved" {
                    let author = &card["flowInstall"]["author"];
                    assert_eq!(*author, json!({"agent_id":"ag_vector_sample"}));
                }
                let answer = json!({"elicitationId":id, "choiceId":choice});
                let reply = f.ok(&app, "consent.answer", answer).await;
                if filing["require_presence"] == true && choice != filing["default"] {
                    // Neither route here can do the check that the card asks for.
                    assert_eq!(reply["code"], "elicitation_presence_required", "{name}");
                    continue;
                }
                assert_eq!(reply["ok"], true, "{name}: {choice}: {reply}");
                let own = json!({"elicitation_id":id});
                let read = f.ok(&filer, "consent.get", own).await;
                assert_eq!(read["answered_choice_id"], choice, "{name}");
            }
        }
    }
}
