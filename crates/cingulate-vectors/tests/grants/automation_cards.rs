//! Files the automation cards of a recording and answers them as an app does.

use crate::{
    automation_cards::{filing, generate, CARDS, CORPUS},
    flow_card_structure, list_signature,
    support::{answer_routes, Fixture},
};
use ck_cingulate::Stamp;
use serde_json::json;

#[tokio::test]
async fn an_app_gets_the_texts_of_an_automation_card_as_filed_and_answers_it() {
    for (name, recorded) in CARDS {
        let (filing, filer) = filing(recorded);
        let install = filing["kind"] == "flow_install";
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
                    ("warnings", "warnings"),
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
                // The history keeps every line but the hash, which tells a person nothing. It
                // starts with what the card warned of.
                let mut facts: Vec<_> = (filing["warnings"].as_array().into_iter().flatten())
                    .map(|text| json!({"label":"Warning", "value":text}))
                    .collect();
                facts.extend(filing["facts"].as_array().unwrap().iter().cloned());
                facts.retain(|fact| fact["label"] != "Code hash");
                let kept = f.history_entry(&id);
                assert_eq!(kept["facts"], json!(facts), "{name}: history");
            }
        }
    }
}

#[tokio::test]
async fn recorded_automation_cards_match_the_live_handler() {
    list_signature::check(CORPUS, &generate().await);
}
