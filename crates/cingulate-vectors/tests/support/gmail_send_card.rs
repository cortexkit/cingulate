use std::{collections::BTreeMap, sync::Arc, time::Duration};

use ck_cingulate::{ScopeLife, Stamp};
use serde_json::{json, Value};
use subc_client_rs::{
    test_support::{ModuleHarness, OperatorAnswer},
    HandlerOutcome, RouteBindRequest, RouteHandle,
};
use subc_protocol::{
    scope::{
        FederatedAttributes, FederatedPeerClass, ParentState, RemoteClaim, ScopeAttributes,
        ScopeKind, ScopeStamp,
    },
    BindIdentity, FrameType, RouteTarget,
};

use crate::{
    mail_send_card::{capture, pretty, result, CedarResolver},
    support::{answer_routes, set_card_check, worker, Fixture},
    transient_preview,
};

#[derive(Clone, Copy)]
pub struct Version {
    pub corpus: &'static str,
    recording: &'static [u8],
    preview_label: &'static str,
    always_allow: Option<&'static [u8]>,
}

pub const V1: Version = Version {
    corpus: "gmail-send-card-served-v1",
    recording: include_bytes!("../inputs/email-send-v1.3/calls.json"),
    preview_label: "What it sends",
    always_allow: None,
};

pub const V2: Version = Version {
    corpus: "gmail-send-card-served-v2",
    recording: include_bytes!("../inputs/email-send-v1.4/calls.json"),
    preview_label: "Email",
    always_allow: Some(include_bytes!(
        "../inputs/email-send-v1.4/always-allow.json"
    )),
};

fn once_features() -> Value {
    json!(["transient-preview", "transient-preview-once"])
}

fn option_presence_features() -> Value {
    json!([
        "transient-preview",
        "transient-preview-once",
        "option-presence"
    ])
}

/// A paired phone on a production build: Approvals counts `userPresence` only
/// from a production phone (`consent-phone-v2`).
fn production_phone() -> Stamp {
    Stamp::from_bind(&answer_routes::phone_bind())
}

/// Emails are everyday cards, and the person's setting asks for a tap.
async fn fixture() -> Fixture {
    let f = transient_preview::fixture_with(Arc::new(CedarResolver)).await;
    set_card_check(&f.handler, "tap").await;
    f
}

async fn local_fixture() -> Fixture {
    let f = fixture().await;
    f.handler
        .set_access_runtime(worker::Runtime::new(Ok(ScopeLife::Live(worker::head()))));
    f
}

async fn file(f: &Fixture, requester: &Stamp, filing: &Value) -> (Vec<u8>, Value, String) {
    let request = pretty(filing);
    let response = match f.handler.handle_stamped(requester, &request).await {
        HandlerOutcome::Response(bytes) => bytes,
        other => panic!("filing: {other:?}"),
    };
    let reply: Value = serde_json::from_slice(&response).unwrap();
    let id = reply["result"]["elicitation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("filing refused: {reply}"))
        .to_owned();
    (request, reply, id)
}

/// A Service Connections call arriving from a paired computer. The daemon owns
/// the federated scope and its subject facts; the filing body supplies neither.
fn federated_requester() -> Stamp {
    let peer = "a".repeat(32);
    let facts = FederatedAttributes::new(
        FederatedPeerClass::Computer,
        peer.clone(),
        "pairing-invented-1".into(),
        "Juniper".into(),
    )
    .with_remote_claim(Some(RemoteClaim::agent("Sage")));
    let scope = ScopeStamp::new(
        worker::principal("callosum"),
        "claim-invented-1",
        1,
        ScopeKind::Federated,
    )
    .with_attributes(ScopeAttributes::new().with_federated(Some(facts)))
    .with_parent_state(Some(ParentState::Linked));
    Stamp::from_bind(
        &RouteBindRequest::new(
            RouteHandle::detached(1, 1),
            RouteTarget::ManagementSurface {
                module_id: "cingulate".into(),
            },
            BindIdentity::new(format!("fed-computer:{peer}"), "invented-session"),
        )
        .with_principal(worker::principal("plexus"))
        .with_scope(scope),
    )
}

/// A daemon-routed call in the same exchange shape as [`capture`], for answers
/// where Approvals must ask the daemon to confirm.
async fn capture_on_route(
    daemon: &mut ModuleHarness,
    route: RouteHandle,
    route_name: &str,
    method: &str,
    params: Value,
) -> Value {
    let request = serde_json::to_vec(&json!({"method": method, "params": params})).unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), async {
        let corr = daemon.send_request(route, request).await;
        daemon.read_reply(route, corr).await
    })
    .await
    .unwrap_or_else(|_| panic!("{method}: module did not reply"));
    assert_eq!(reply.header.ty, FrameType::Response, "{method}: {reply:?}");
    let reply: Value = serde_json::from_slice(&reply.body).unwrap();
    json!({"route": route_name, "method": method, "params": params, "reply": reply})
}

/// The daemon-bound question bodies sent since the start, in order.
fn confirm_bodies(daemon: &ModuleHarness) -> Vec<Value> {
    let asked: Vec<_> = daemon.confirm_requests().map(|(corr, _)| corr).collect();
    daemon
        .observed_frames()
        .iter()
        .filter(|frame| {
            frame.header.channel == 0
                && frame.header.ty == FrameType::Request
                && asked.contains(&frame.header.corr)
        })
        .map(|frame| serde_json::from_slice(&frame.body).unwrap())
        .collect()
}

impl Version {
    pub fn recording(&self) -> Value {
        serde_json::from_slice(self.recording).unwrap()
    }

    pub fn always_allow_recording(&self) -> Option<Value> {
        self.always_allow
            .map(|bytes| serde_json::from_slice(bytes).unwrap())
    }

    fn filing(&self, carrier: &str) -> Value {
        let recording = self.recording();
        let filing = recording["consent_request"][carrier].clone();
        assert_eq!(filing["method"], "consent.request");
        assert!(filing["params"].is_object());
        filing
    }

    async fn local(&self) -> BTreeMap<String, Vec<u8>> {
        let f = local_fixture().await;
        let requester = worker::stamp("plexus", ScopeKind::Head);
        let filing = self.filing("local");
        let (filing_bytes, reply, id) = file(&f, &requester, &filing).await;
        let features = once_features();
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
        assert_eq!(result(&phone_get)["scope"], filing["params"]["scope"]);
        assert_eq!(result(&phone_get)["options"], filing["params"]["options"]);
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
        assert_eq!(
            result(&open)["text"],
            filing["params"]["transient_preview"]["text"]
        );
        assert_eq!(result(&open)["label"], self.preview_label);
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
        assert_eq!(result(&requester_get)["scope"], filing["params"]["scope"]);

        let mut files = BTreeMap::new();
        files.insert("filing.json".into(), filing_bytes);
        for (name, value) in [
            ("filing-reply.json", reply),
            ("phone-list.json", list),
            ("phone-get.json", phone_get),
            ("phone-get-preview-only.json", old_get),
            ("paired-desktop-get.json", desktop),
            ("local-desktop-get.json", local),
            ("phone-preview-open.json", open),
            ("phone-answer.json", answer),
            ("requester-get.json", requester_get),
        ] {
            files.insert(name.into(), pretty(&value));
        }
        files
    }

    /// File a card in a fresh store and record its filing, the pending card on each
    /// operator route and the opened preview.
    async fn pending_card(
        &self,
        prefix: &str,
        f: &Fixture,
        requester: &Stamp,
        filing: &Value,
    ) -> (BTreeMap<String, Vec<u8>>, Value) {
        let (filing_bytes, reply, id) = file(f, requester, filing).await;
        let features = once_features();
        let params = json!({"elicitationId":id, "clientFeatures":features});
        let phone_get = capture(
            f,
            "phone",
            &transient_preview::phone(),
            "consent.get",
            params.clone(),
        )
        .await;
        assert_eq!(result(&phone_get)["options"], filing["params"]["options"]);
        assert_eq!(result(&phone_get)["transientPreview"]["complete"], true);
        let desktop = capture(
            f,
            "paired_desktop",
            &transient_preview::paired_desktop(),
            "consent.get",
            params.clone(),
        )
        .await;
        assert_eq!(result(&desktop), result(&phone_get));
        let local = capture(
            f,
            "local_desktop",
            &transient_preview::local_desktop(),
            "consent.get",
            params.clone(),
        )
        .await;
        assert_eq!(result(&local), result(&phone_get));
        let open = capture(
            f,
            "phone",
            &transient_preview::phone(),
            "consent.preview_open",
            params,
        )
        .await;
        assert_eq!(
            result(&open)["text"],
            filing["params"]["transient_preview"]["text"]
        );
        assert_eq!(result(&open)["label"], self.preview_label);

        let mut files = BTreeMap::new();
        files.insert(format!("{prefix}-filing.json"), filing_bytes);
        for (name, value) in [
            ("filing-reply", &reply),
            ("phone-get", &phone_get),
            ("paired-desktop-get", &desktop),
            ("local-desktop-get", &local),
            ("phone-preview-open", &open),
        ] {
            files.insert(format!("{prefix}-{name}.json"), pretty(value));
        }
        (files, result(&phone_get).clone())
    }

    /// The same local call with one recipient in `To` and no `Cc` or `Bcc` recipients.
    async fn single_recipient(&self) -> BTreeMap<String, Vec<u8>> {
        let f = local_fixture().await;
        let filing = self.filing("local_single_recipient");
        let requester = worker::stamp("plexus", ScopeKind::Head);
        let (files, card) = self
            .pending_card("single-recipient", &f, &requester, &filing)
            .await;
        assert_eq!(card["scope"], filing["params"]["scope"]);
        assert_eq!(card["subject"]["label"], "Cedar");
        files
    }

    async fn federated(&self) -> BTreeMap<String, Vec<u8>> {
        let f = fixture().await;
        let filing = self.filing("paired");
        assert!(filing["params"].get("scope").is_none());
        let (files, card) = self
            .pending_card("federated", &f, &federated_requester(), &filing)
            .await;
        assert!(card.get("scope").is_none());
        assert_eq!(card["subject"]["label"], "Juniper · Sage");
        assert_eq!(
            card["prompt"],
            "“Juniper” says Fonso Sage wants to make changes in Gmail (Send message)"
        );
        files
    }

    /// A card with a third choice that asks for its own presence check, beside
    /// "Send" which stays one press.
    async fn always_allow_cards(&self) -> BTreeMap<String, Vec<u8>> {
        let recorded = self.always_allow_recording().unwrap();
        let filing = recorded["consent_request"].clone();
        assert_eq!(filing["method"], "consent.request");
        let options = filing["params"]["options"].as_array().unwrap();
        assert_eq!(options.len(), 3);
        assert_eq!(options[0]["id"], "approve");
        assert_eq!(options[1]["id"], "always_exact");
        assert_eq!(options[1]["require_presence"], true);
        assert_eq!(options[2]["id"], "deny");

        let f = local_fixture().await;
        let phone = production_phone();
        let requester = worker::stamp("plexus", ScopeKind::Head);
        let (filing_bytes, reply, id) = file(&f, &requester, &filing).await;
        let features = option_presence_features();
        let params = json!({"elicitationId":id, "clientFeatures":features});

        let phone_get = capture(&f, "phone", &phone, "consent.get", params.clone()).await;
        assert_eq!(result(&phone_get)["options"], json!(options));
        assert_eq!(result(&phone_get)["options"][1]["require_presence"], true);
        // The card itself needs a tap, only the lasting choice needs the check.
        assert!(result(&phone_get).get("requirePresence").is_none());
        assert_eq!(result(&phone_get)["transientPreview"]["complete"], true);
        assert_eq!(result(&phone_get)["scope"], filing["params"]["scope"]);
        assert_eq!(result(&phone_get)["subject"]["label"], "Cedar");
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

        // An app without `option-presence` still gets the card and its one-press choices.
        let without_option_presence = capture(
            &f,
            "phone",
            &phone,
            "consent.get",
            json!({"elicitationId":id, "clientFeatures":once_features()}),
        )
        .await;
        assert_eq!(
            result(&without_option_presence)["options"],
            json!([options[0].clone(), options[2].clone()])
        );
        assert_eq!(
            result(&without_option_presence)["transientPreview"]["complete"],
            true
        );

        let open = capture(&f, "phone", &phone, "consent.preview_open", params.clone()).await;
        assert_eq!(
            result(&open)["text"],
            filing["params"]["transient_preview"]["text"]
        );
        assert_eq!(result(&open)["label"], self.preview_label);
        let challenge = result(&open)["challenge"].as_str().unwrap().to_owned();

        let unverified_params = json!({
            "elicitationId": id,
            "choiceId": "always_exact",
            "clientFeatures": features,
            "previewChallenge": challenge,
        });
        let unverified = capture(&f, "phone", &phone, "consent.answer", unverified_params).await;
        assert_eq!(result(&unverified)["ok"], false);
        assert_eq!(result(&unverified)["code"], "elicitation_presence_required");
        assert_eq!(result(&unverified)["elicitation"]["state"], "pending");

        let mut verified_params = unverified["params"].clone();
        verified_params["userPresence"] = json!("verified");
        let answer = capture(&f, "phone", &phone, "consent.answer", verified_params).await;
        assert_eq!(result(&answer)["ok"], true);
        assert_eq!(
            result(&answer)["elicitation"]["answeredChoiceId"],
            "always_exact"
        );
        assert_eq!(result(&answer)["elicitation"]["presence"], "verified");

        let requester_get = capture(
            &f,
            "requester",
            &requester,
            "consent.get",
            json!({"elicitation_id": id}),
        )
        .await;
        assert_eq!(
            result(&requester_get)["answered_choice_id"],
            recorded["answer"]["answered_choice_id"]
        );
        assert_eq!(
            result(&requester_get)["presence"],
            recorded["answer"]["presence"]
        );

        // A second pending card answered on the local Desktop: Approvals asks the
        // daemon with the option's label, so the call goes through a daemon route.
        let desktop_answer = local_desktop_answer(&filing, &requester, &features).await;
        // A third pending card answered with "Send" on the phone asks for nothing.
        let send_answer = phone_send_answer(&filing, &requester, &features).await;

        let mut files = BTreeMap::new();
        files.insert("always-allow-filing.json".into(), filing_bytes);
        for (name, value) in [
            ("filing-reply", reply),
            ("phone-get", phone_get),
            ("paired-desktop-get", desktop),
            ("local-desktop-get", local),
            ("phone-get-without-option-presence", without_option_presence),
            ("phone-preview-open", open),
            ("phone-answer-unverified", unverified),
            ("phone-answer", answer),
            ("requester-get", requester_get),
            ("local-desktop-answer", desktop_answer),
            ("phone-answer-send", send_answer),
        ] {
            files.insert(format!("always-allow-{name}.json"), pretty(&value));
        }
        files
    }

    pub async fn generate(&self) -> BTreeMap<String, Vec<u8>> {
        let mut files = self.local().await;
        files.append(&mut self.single_recipient().await);
        files.append(&mut self.federated().await);
        if self.always_allow.is_some() {
            files.append(&mut self.always_allow_cards().await);
        }
        files
    }
}

async fn local_desktop_answer(filing: &Value, requester: &Stamp, features: &Value) -> Value {
    let f = local_fixture().await;
    let served = f.handler.clone();
    let mut daemon = ModuleHarness::start(|_| served, [OperatorAnswer::Confirmed]).await;
    let route = daemon.bind_route(answer_routes::local_bind()).await;
    // HELLO from the test daemon opens a fresh store, so file only after binding.
    let (_, _, id) = file(&f, requester, filing).await;
    let params = json!({"elicitationId": id, "clientFeatures": features});
    let open = capture_on_route(
        &mut daemon,
        route,
        "local_desktop",
        "consent.preview_open",
        params,
    )
    .await;
    assert_eq!(
        result(&open)["text"],
        filing["params"]["transient_preview"]["text"]
    );
    let challenge = result(&open)["challenge"].as_str().unwrap().to_owned();
    let answer_params = json!({
        "elicitationId": id,
        "choiceId": "always_exact",
        "clientFeatures": features,
        "previewChallenge": challenge,
    });
    let answer = capture_on_route(
        &mut daemon,
        route,
        "local_desktop",
        "consent.answer",
        answer_params,
    )
    .await;
    assert_eq!(result(&answer)["ok"], true, "{answer}");
    assert_eq!(
        result(&answer)["elicitation"]["answeredChoiceId"],
        "always_exact"
    );
    assert_eq!(result(&answer)["elicitation"]["presence"], "verified");
    let confirms = confirm_bodies(&daemon);
    assert_eq!(confirms.len(), 1, "one local Desktop check: {confirms:?}");
    assert_eq!(
        confirms[0]["summary"],
        filing["params"]["options"][1]["label"]
    );
    daemon.shutdown().await;

    let mut recorded = answer;
    recorded["operator_confirm"] = confirms[0].clone();
    recorded
}

async fn phone_send_answer(filing: &Value, requester: &Stamp, features: &Value) -> Value {
    let f = local_fixture().await;
    let served = f.handler.clone();
    let mut daemon = ModuleHarness::start(|_| served, []).await;
    let route = daemon.bind_route(answer_routes::phone_bind()).await;
    // HELLO from the test daemon opens a fresh store, so file only after binding.
    let (_, _, id) = file(&f, requester, filing).await;
    let params = json!({"elicitationId": id, "clientFeatures": features});
    let open = capture_on_route(&mut daemon, route, "phone", "consent.preview_open", params).await;
    let challenge = result(&open)["challenge"].as_str().unwrap().to_owned();
    let answer_params = json!({
        "elicitationId": id,
        "choiceId": "approve",
        "clientFeatures": features,
        "previewChallenge": challenge,
    });
    let answer =
        capture_on_route(&mut daemon, route, "phone", "consent.answer", answer_params).await;
    assert_eq!(result(&answer)["ok"], true, "{answer}");
    assert_eq!(
        result(&answer)["elicitation"]["answeredChoiceId"],
        "approve"
    );
    assert!(result(&answer)["elicitation"].get("presence").is_none());
    assert_eq!(daemon.confirm_requests().count(), 0);
    daemon.shutdown().await;
    answer
}
