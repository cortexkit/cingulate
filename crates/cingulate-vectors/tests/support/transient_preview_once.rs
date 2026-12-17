use std::collections::BTreeMap;

use ck_cingulate::Stamp;
use serde_json::{json, Value};

use crate::{
    support::{owner, Fixture},
    transient_preview::{digest, filing, fixture, local_desktop, paired_desktop, phone, TEXT},
    watch_pending::Watch,
};

pub const CORPUS: &str = "transient-preview-once-v1";
const LABEL: &str = "Email";

fn send_filing() -> Value {
    let mut body = filing(LABEL, TEXT);
    body["title"] = json!("Send an email");
    body["prompt"] = json!("Send this email?");
    body["scope"] = json!({"operation": "mail.send"});
    body["facts"] = json!([]);
    body["transient_preview"]["complete"] = json!(true);
    body["options"] = json!([
        {"id": "send", "label": "Send", "effect": "grant", "once": true},
        {"id": "deny", "label": "Don't send", "effect": "decline"}
    ]);
    body
}

async fn capture(f: &Fixture, route: &str, stamp: &Stamp, method: &str, params: Value) -> Value {
    let reply = match f.call(stamp, method, params.clone()).await {
        Ok(result) => json!({"result": result}),
        Err(error) => json!({"error": error}),
    };
    json!({"route": route, "method": method, "params": params, "reply": reply})
}

fn result(case: &Value) -> &Value {
    case["reply"]
        .get("result")
        .unwrap_or_else(|| panic!("{case}"))
}

async fn file(f: &Fixture, body: Value) -> Value {
    capture(f, "requester", &owner(), "consent.request", body).await
}

async fn walkthrough(route: &str, stamp: &Stamp, features: Value, once: bool) -> Value {
    let f = fixture().await;
    let watch_params = json!({"clientFeatures": features});
    let mut watch = Watch::open(&f.handler, stamp, watch_params.clone());
    let reread = watch.next_value().await;
    assert_eq!(reread, json!({"type": "reread"}));
    let filed = file(&f, send_filing()).await;
    let id = &result(&filed)["elicitation_id"];
    assert!(id.is_string());
    let changed = watch.next_value().await;
    let params = json!({"elicitationId": id, "clientFeatures": features});
    let list = capture(
        &f,
        route,
        stamp,
        "consent.list_pending",
        watch_params.clone(),
    )
    .await;
    let get = capture(&f, route, stamp, "consent.get", params.clone()).await;
    let card = result(&get);
    assert_eq!(card["transientPreview"]["label"], LABEL);
    assert_eq!(card["transientPreview"]["bytes"], TEXT.len());
    if once {
        assert_eq!(card["transientPreview"]["complete"], true);
        assert_eq!(card["options"][0]["once"], true);
    } else {
        assert!(card["transientPreview"].get("complete").is_none());
        assert!(card["options"][0].get("once").is_none());
    }
    assert_eq!(result(&list)["records"], json!([card]));
    assert_eq!(changed["card"], *card);

    let open = capture(&f, route, stamp, "consent.preview_open", params.clone()).await;
    assert_eq!(result(&open)["text"], TEXT);
    let challenge = result(&open)["challenge"].as_str().unwrap();
    let approve = capture(
        &f,
        route,
        stamp,
        "consent.answer",
        json!({
            "elicitationId": id, "clientFeatures": features,
            "choiceId": "send", "previewChallenge": challenge,
        }),
    )
    .await;
    assert_eq!(result(&approve)["ok"], true);
    assert!(!approve["reply"].to_string().contains(challenge));
    assert!(!approve["reply"].to_string().contains("Café"));
    let settled = capture(&f, route, stamp, "consent.get", params).await;
    assert!(result(&settled).get("transientPreview").is_none());
    assert!(result(&settled)["options"][0].get("once").is_none());
    let watch_settled = watch.next_value().await;
    watch.unsubscribe();
    assert_eq!(watch_settled["card"], *result(&settled));
    let requester = capture(
        &f,
        "requester",
        &owner(),
        "consent.get",
        json!({"elicitation_id": id}),
    )
    .await;
    assert_eq!(result(&requester)["preview_digest"], digest(LABEL, TEXT));
    json!({
        "file": filed,
        "watch": {"route": route, "params": watch_params, "items": [reread, changed, watch_settled]},
        "list": list, "get": get, "preview_open": open, "approve": approve,
        "settled_get": settled, "requester_get": requester,
    })
}

fn new_features() -> Value {
    json!(["transient-preview", "transient-preview-once"])
}

async fn readers(route: &str, stamp: Stamp) -> Value {
    json!({
        "new_reader": walkthrough(route, &stamp, new_features(), true).await,
        "old_reader": walkthrough(route, &stamp, json!(["transient-preview"]), false).await,
    })
}

async fn filing_refusals() -> Value {
    let f = fixture().await;
    let mut cases = BTreeMap::new();
    let mut record = |name, mutate: fn(&mut Value)| {
        let mut body = send_filing();
        mutate(&mut body);
        cases.insert(name, body);
    };
    record("complete_false", |b| {
        b["transient_preview"]["complete"] = json!(false)
    });
    record("complete_not_boolean", |b| {
        b["transient_preview"]["complete"] = json!("true")
    });
    record("once_false", |b| b["options"][0]["once"] = json!(false));
    record("once_not_boolean", |b| {
        b["options"][0]["once"] = Value::Null
    });
    record("once_on_other_kind", |b| {
        b["kind"] = json!("package");
        b.as_object_mut().unwrap().remove("transient_preview");
    });
    record("multiple_once_options", |b| {
        b["options"].as_array_mut().unwrap().push(json!({
            "id": "also_send", "label": "Also send", "effect": "grant", "once": true,
        }));
    });
    record("once_on_decline", |b| {
        b["options"][0].as_object_mut().unwrap().remove("once");
        b["options"][1]["once"] = json!(true);
    });
    record("once_without_preview", |b| {
        b.as_object_mut().unwrap().remove("transient_preview");
    });
    record("once_without_complete", |b| {
        b["transient_preview"]
            .as_object_mut()
            .unwrap()
            .remove("complete");
    });
    record("forged_preview_complete", |b| {
        b["preview_complete"] = json!(true)
    });
    let mut refusals = serde_json::Map::new();
    for (name, body) in cases {
        let case = file(&f, body).await;
        assert_eq!(
            case["reply"]["error"]["code"],
            "elicitation_invalid_request"
        );
        refusals.insert(name.into(), case);
    }
    Value::Object(refusals)
}

async fn decline() -> Value {
    let f = fixture().await;
    let filed = file(&f, send_filing()).await;
    let decline = capture(
        &f,
        "phone",
        &phone(),
        "consent.answer",
        json!({
            "elicitationId": result(&filed)["elicitation_id"],
            "clientFeatures": new_features(), "choiceId": "deny",
        }),
    )
    .await;
    assert_eq!(result(&decline)["ok"], true);
    json!({"file": filed, "decline": decline})
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    [
        ("phone.json", readers("phone", phone()).await),
        (
            "paired-desktop.json",
            readers("paired_desktop", paired_desktop()).await,
        ),
        (
            "local-desktop.json",
            readers("local_desktop", local_desktop()).await,
        ),
        ("filing-refusals.json", filing_refusals().await),
        ("decline.json", decline().await),
    ]
    .into_iter()
    .map(|(name, value)| {
        let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
        bytes.push(b'\n');
        (name.into(), bytes)
    })
    .collect()
}
