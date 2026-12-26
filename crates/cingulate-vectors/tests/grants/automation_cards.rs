//! Files the automation cards of a recording and answers them as an app does.

use crate::{
    flow_card_structure,
    support::{answer_routes, stamp, worker, Fixture},
};
use ck_cingulate::Stamp;
use serde_json::{json, Value};

const CARDS: [(&str, &str); 14] = [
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
];

#[tokio::test]
async fn an_app_gets_the_texts_of_an_automation_card_as_filed_and_answers_it() {
    for (name, recorded) in CARDS {
        let recorded: Value = serde_json::from_str(recorded).unwrap();
        let install = recorded.get("params").is_some();
        let (filing, filer) = if install {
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
        for (app, phone) in [
            (Stamp::from_bind(&answer_routes::phone_bind()), true),
            (flow_card_structure::desktop(), false),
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
                if install {
                    let filed = &filing["flow_install"]["author"];
                    assert_eq!(card["flowInstall"]["author"], *filed, "{name}");
                }
                let mut answer = json!({"elicitationId":id, "choiceId":choice});
                if filing["require_presence"] == true && choice != filing["default"] {
                    // Without the check that the card asks for there's no yes. A phone does it
                    // itself and says so; the desktop's needs the service, which isn't here.
                    let reply = f.ok(&app, "consent.answer", answer.clone()).await;
                    assert_eq!(reply["code"], "elicitation_presence_required", "{name}");
                    if !phone {
                        continue;
                    }
                    answer["userPresence"] = json!("verified");
                }
                let reply = f.ok(&app, "consent.answer", answer).await;
                assert_eq!(reply["ok"], true, "{name}: {choice}: {reply}");
                let own = json!({"elicitation_id":id});
                let read = f.ok(&filer, "consent.get", own).await;
                assert_eq!(read["answered_choice_id"], choice, "{name}");
                // The history keeps every line but the hash, which tells a person nothing.
                let mut facts = filing["facts"].as_array().unwrap().clone();
                facts.retain(|fact| fact["label"] != "Code hash");
                let kept = f.history_entry(&id);
                assert_eq!(kept["facts"], json!(facts), "{name}: history");
            }
        }
    }
}
