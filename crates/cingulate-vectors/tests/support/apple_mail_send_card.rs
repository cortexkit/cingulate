use std::{collections::BTreeMap, sync::Arc};

use async_trait::async_trait;
use ck_cingulate::{ResolvedAgent, Resolver, ScopeLife, Stamp};
use serde_json::{json, Value};
use subc_client_rs::HandlerOutcome;
use subc_protocol::scope::ScopeKind;

use crate::{
    support::{worker, Fixture},
    transient_preview,
};

/// Display name for the stamped `agent-alf` on this corpus. The phone header is
/// this name plus " asks"; the agent id stays the synthetic stamp id.
struct CedarResolver;

#[async_trait]
impl Resolver for CedarResolver {
    async fn resolve(&self, agent: &str) -> Result<Option<ResolvedAgent>, String> {
        assert_eq!(agent, "agent-alf");
        Ok(Some(ResolvedAgent {
            name: Some("Cedar".into()),
            retired: false,
        }))
    }
}

pub const CORPUS: &str = "apple-mail-send-card-served-v1";
const FILING: &[u8] =
    include_bytes!("../../../../test-vectors/apple-mail-send-card-served-v1/filing.json");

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

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let f = transient_preview::fixture_with(Arc::new(CedarResolver)).await;
    f.handler
        .set_access_runtime(worker::Runtime::new(Ok(ScopeLife::Live(worker::head()))));
    let requester = worker::stamp("cerebellum", ScopeKind::Head);
    let response = match f.handler.handle_stamped(&requester, FILING).await {
        HandlerOutcome::Response(bytes) => bytes,
        other => panic!("filing: {other:?}"),
    };
    let reply: Value = serde_json::from_slice(&response).unwrap();
    let id = reply["result"]["elicitation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("filing refused: {reply}"));
    let features = json!(["transient-preview", "transient-preview-once"]);
    let params = json!({"elicitationId":id, "clientFeatures":features});
    let list = capture(
        &f,
        "phone",
        &transient_preview::phone(),
        "consent.list_pending",
        json!({"clientFeatures":features}),
    )
    .await;
    let phone_get = capture(
        &f,
        "phone",
        &transient_preview::phone(),
        "consent.get",
        params.clone(),
    )
    .await;
    assert_eq!(result(&list)["records"], json!([result(&phone_get)]));
    let old_get = capture(
        &f,
        "phone",
        &transient_preview::phone(),
        "consent.get",
        json!({"elicitationId":id,"clientFeatures":["transient-preview"]}),
    )
    .await;
    assert_eq!(result(&phone_get)["subject"]["agentId"], "agent-alf");
    assert_eq!(result(&phone_get)["subject"]["label"], "Cedar");
    assert_eq!(result(&phone_get)["title"], "Send email with Apple Mail");
    assert_eq!(
        result(&phone_get)["prompt"],
        "Send this email with Apple Mail?"
    );
    assert_eq!(result(&phone_get)["options"][0]["once"], true);
    assert_eq!(result(&phone_get)["transientPreview"]["complete"], true);
    assert!(result(&old_get)["options"][0].get("once").is_none());
    assert!(result(&old_get)["transientPreview"]
        .get("complete")
        .is_none());
    let desktop = capture(
        &f,
        "paired_desktop",
        &transient_preview::paired_desktop(),
        "consent.get",
        params.clone(),
    )
    .await;
    assert_eq!(result(&desktop), result(&phone_get));
    let local = capture(
        &f,
        "local_desktop",
        &transient_preview::local_desktop(),
        "consent.get",
        params.clone(),
    )
    .await;
    assert_eq!(result(&local), result(&phone_get));
    let open = capture(
        &f,
        "phone",
        &transient_preview::phone(),
        "consent.preview_open",
        params,
    )
    .await;
    let filing: Value = serde_json::from_slice(FILING).unwrap();
    assert_eq!(
        result(&open)["text"],
        filing["params"]["transient_preview"]["text"]
    );
    assert_eq!(result(&open)["label"], "Email");
    let challenge = result(&open)["challenge"].as_str().unwrap();
    let answer = capture(&f, "phone", &transient_preview::phone(), "consent.answer", json!({"elicitationId":id,"clientFeatures":features,"choiceId":"approve","previewChallenge":challenge})).await;
    assert_eq!(result(&answer)["ok"], true);
    let requester_get = capture(
        &f,
        "requester",
        &requester,
        "consent.get",
        json!({"elicitation_id":id}),
    )
    .await;
    assert_eq!(result(&requester_get)["subject"]["label"], "Cedar");
    assert_eq!(result(&requester_get)["subject"]["agent_id"], "agent-alf");
    assert_eq!(
        result(&requester_get)["preview_digest"],
        "b2119dc57d406880728dc188d6e0217ddc93049e95c65f19193e6f424e0f0405"
    );
    let cases = [
        ("filing-reply.json", reply),
        ("phone-list.json", list),
        ("phone-get.json", phone_get),
        ("phone-get-preview-only.json", old_get),
        ("paired-desktop-get.json", desktop),
        ("local-desktop-get.json", local),
        ("phone-preview-open.json", open),
        ("phone-answer.json", answer),
        ("requester-get.json", requester_get),
    ];
    cases
        .into_iter()
        .map(|(name, value)| {
            let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
            bytes.push(b'\n');
            (name.into(), bytes)
        })
        .collect()
}
