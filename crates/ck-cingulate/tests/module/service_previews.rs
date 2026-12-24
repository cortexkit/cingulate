//! Service Connections' recorded filings for calls whose arguments a person reads
//! before deciding.

use super::*;

const FEATURES: [&str; 2] = ["transient-preview", "transient-preview-once"];

/// The module on the route of an agent that calls one of its tools.
fn for_agent() -> Stamp {
    let mut stamp = stamp("reserved:plexus");
    stamp.carried_agent_id = "agent-A".into();
    stamp
}

async fn on_card(f: &Fixture, app: &Stamp, method: &str, id: &str, more: Value) -> Value {
    let mut params = json!({"elicitationId": id, "clientFeatures": FEATURES});
    params
        .as_object_mut()
        .unwrap()
        .extend(more.as_object().unwrap().clone());
    ok(&f.handler, app, method, params).await
}

/// Every app reads the exact text that was filed, learns whether it is complete, and
/// can approve only after reading it. None of the choices needs `once` for that.
#[tokio::test]
async fn an_app_shows_the_filed_text_unchanged_before_it_can_approve() {
    for request in [
        include_str!("../fixtures/service-card-previews-v1/short.json"),
        include_str!("../fixtures/service-card-previews-v1/unseen-characters.json"),
        include_str!("../fixtures/service-card-previews-v1/withheld-word.json"),
        include_str!("../fixtures/service-card-previews-v1/cut.json"),
        include_str!("../fixtures/service-card-previews-v1/long-line.json"),
        include_str!("../fixtures/service-card-previews-v1/many-lines.json"),
    ] {
        let request: Value = serde_json::from_str(request).unwrap();
        let filed = &request["transient_preview"];
        for app in [local_desktop(), paired_desktop(), paired_phone()] {
            for choice in ["approve", "always_action"] {
                let f = Fixture::open(Some("m1")).await;
                let id = f.request(&for_agent(), request.clone()).await;

                let card = on_card(&f, &app, "consent.get", &id, json!({})).await;
                assert_eq!(card["title"], request["title"]);
                assert_eq!(card["prompt"], request["prompt"]);
                assert_eq!(card["facts"], request["facts"]);
                assert_eq!(card["transientPreview"]["label"], filed["label"]);
                assert_eq!(
                    card["transientPreview"]["bytes"],
                    filed["text"].as_str().unwrap().len()
                );
                assert_eq!(
                    card["transientPreview"].get("complete"),
                    filed.get("complete")
                );

                let unread =
                    on_card(&f, &app, "consent.answer", &id, json!({"choiceId": choice})).await;
                assert_eq!(unread["code"], "elicitation_preview_required", "{unread}");

                let opened = on_card(&f, &app, "consent.preview_open", &id, json!({})).await;
                assert_eq!(opened["text"], filed["text"]);
                let answered = on_card(
                    &f,
                    &app,
                    "consent.answer",
                    &id,
                    json!({"choiceId": choice, "previewChallenge": opened["challenge"]}),
                )
                .await;
                assert_eq!(answered["ok"], true, "{answered}");
                assert_eq!(answered["elicitation"]["answeredChoiceId"], choice);
            }
        }
    }
}

/// For a connection whose texts may be stored, the same text is an ordinary preview.
#[tokio::test]
async fn a_stored_preview_is_served_as_filed() {
    let request: Value = serde_json::from_str(include_str!(
        "../fixtures/service-card-previews-v1/reviewed-connection.json"
    ))
    .unwrap();
    let f = Fixture::open(Some("m1")).await;
    let id = f.request(&for_agent(), request.clone()).await;
    let card = on_card(&f, &paired_phone(), "consent.get", &id, json!({})).await;
    assert!(request["preview"].is_object() || request["preview"].is_string());
    assert_eq!(card["preview"], request["preview"]);
    assert!(card.get("transientPreview").is_none());
}
