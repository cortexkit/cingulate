//! Agent Coordination's cards asking whether an installed module may work in the
//! person's chats: both principal spellings, own-route admission, "Verify it's
//! you" on every allowing choice, and the other requesters' unchanged rules.

use super::*;
use subc_protocol::scope::{ScopeAttributes, ScopeKind, ScopeStamp};

fn own_route(module_id: &str) -> Stamp {
    flow_card_requester(module_id, false)
}

fn filing() -> Value {
    json!({
        "kind": "consent",
        "title": "Allow \"key-guard\" in your chats?",
        "prompt": "Until you answer, key-guard isn't used in any chat.",
        "target": {"kind": "module", "label": "key-guard"},
        "facts": [
            {"label": "Module", "value": "key-guard"},
            {"label": "Program", "value": "/Users/zoe/modules/key-guard/bin/key-guard"},
            {"label": "Your messages", "value": "Can read them and change them before the model sees them"},
            {"label": "Tool calls", "value": "Can stop a tool call before it runs (only bash)"},
            {"label": "If it isn't running", "value": "Your messages wait"}
        ],
        "options": [
            {"id": "allow", "label": "Allow", "effect": "grant"},
            {"id": "deny", "label": "Don't allow", "effect": "decline"}
        ],
        "default": "deny",
        "urgency": "normal",
        "on_expiry": "deny",
        "late_execution": "execute",
        "material_damage": true,
        "require_presence": true,
        "scope": {"operation": "chat_module", "module_id": "key-guard"},
        "dedup_key": "chat-module:key-guard"
    })
}

fn scoped_route(module_id: &str, kind: ScopeKind, agent: Option<&str>) -> Stamp {
    let mut attributes = ScopeAttributes::new();
    if let Some(agent) = agent {
        attributes = attributes.with_agent_id(Some(agent.into()));
    }
    let scope = ScopeStamp::new(
        Principal::Reserved {
            module_id: "prefrontal".into(),
        },
        "sc_chat",
        4,
        kind,
    )
    .with_attributes(attributes)
    .with_owner_authorized(true);
    let req = RouteBindRequest::new(
        RouteHandle::detached(5, 2),
        RouteTarget::ManagementSurface {
            module_id: "cingulate".into(),
        },
        BindIdentity::new("test-harness", "session"),
    )
    .with_principal(Principal::Reserved {
        module_id: module_id.into(),
    })
    .with_scope(scope);
    Stamp::from_bind(&req)
}

/// A production phone stamp, so `userPresence: "verified"` satisfies the check.
fn production_phone() -> Stamp {
    Stamp {
        production_peer_build: true,
        ..paired_phone()
    }
}

#[tokio::test]
async fn prefrontal_consent_from_an_agent_route_is_refused_before_decode() {
    let f = Fixture::open(None).await;
    for module_id in ["prefrontal", "prefrontal-core"] {
        let label = format!("reserved:{module_id}");
        let carried_without_scope = Stamp {
            carried_agent_id: "agent-alf".into(),
            ..own_route(module_id)
        };
        for route in [
            scoped_route(module_id, ScopeKind::Head, Some("agent-alf")),
            // A session scope with no agent id is still a session scope.
            scoped_route(module_id, ScopeKind::Head, None),
            scoped_route(module_id, ScopeKind::Worker, None),
            carried_without_scope,
        ] {
            let message = f
                .unchanged_error(
                    &route,
                    "consent.request",
                    filing(),
                    "elicitation_requester_refused",
                )
                .await;
            assert!(message.contains(&label), "{label}: {message}");
            // Refused from the route stamp before the filing body is decoded.
            f.unchanged_error(
                &route,
                "consent.request",
                json!({"kind": "consent", "options": "not-an-array"}),
                "elicitation_requester_refused",
            )
            .await;
        }

        // Existing flow_install rules on an agent's scope do not change.
        let scoped = scoped_route(module_id, ScopeKind::Head, Some("agent-alf"));
        let id = f.request(&scoped, kind_body("flow_install")).await;
        let card = ok(
            &f.handler,
            &scoped,
            "consent.get",
            json!({"elicitation_id": id}),
        )
        .await;
        assert_eq!(card["subject"]["agent_id"], "agent-alf");
    }
}

#[tokio::test]
async fn prefrontal_consent_every_allowing_option_needs_verify_its_you() {
    let f = Fixture::open(None).await;
    for module_id in ["prefrontal", "prefrontal-core"] {
        let requester = own_route(module_id);

        let mut missing = filing();
        missing.as_object_mut().unwrap().remove("require_presence");
        f.unchanged_error(
            &requester,
            "consent.request",
            missing,
            "elicitation_invalid_request",
        )
        .await;

        let mut off = filing();
        off["require_presence"] = json!(false);
        f.unchanged_error(
            &requester,
            "consent.request",
            off,
            "elicitation_invalid_request",
        )
        .await;

        // Two allowing options: checking only one is not enough.
        let mut partial = filing();
        partial.as_object_mut().unwrap().remove("require_presence");
        partial["options"] = json!([
            {"id":"allow","label":"Allow","effect":"grant","require_presence":true},
            {"id":"always","label":"Always allow","effect":"grant"},
            {"id":"deny","label":"Don't allow","effect":"decline"}
        ]);
        f.unchanged_error(
            &requester,
            "consent.request",
            partial,
            "elicitation_invalid_request",
        )
        .await;

        // An option with an effect Approvals doesn't know still allows
        // something, and options[].require_presence is only for `grant`.
        let mut unknown_effect = filing();
        unknown_effect
            .as_object_mut()
            .unwrap()
            .remove("require_presence");
        unknown_effect["options"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":"custom","label":"Custom allow","effect":"custom_allow"}));
        f.unchanged_error(
            &requester,
            "consent.request",
            unknown_effect.clone(),
            "elicitation_invalid_request",
        )
        .await;
        unknown_effect["require_presence"] = json!(true);
        f.request(&requester, unknown_effect).await;

        // Option-level require_presence on every allowing option is accepted,
        // and Approvals still refuses an unchecked approval of that option.
        let mut per_option = filing();
        per_option["dedup_key"] = json!("chat-module:key-guard:option");
        per_option
            .as_object_mut()
            .unwrap()
            .remove("require_presence");
        per_option["options"][0]["require_presence"] = json!(true);
        let id = f.request(&requester, per_option).await;

        let unchecked = ok(
            &f.handler,
            &production_phone(),
            "consent.answer",
            json!({"elicitationId": id, "choiceId": "allow", "clientFeatures": ["option-presence"]}),
        )
        .await;
        assert_eq!(unchecked["ok"], false, "{unchecked}");
        assert_eq!(unchecked["code"], "elicitation_presence_required");
        assert_eq!(unchecked["elicitation"]["state"], "pending");

        // A reader without option-presence isn't even offered that choice.
        let undeclared = ok(
            &f.handler,
            &production_phone(),
            "consent.answer",
            json!({"elicitationId": id, "choiceId": "allow", "userPresence": "verified"}),
        )
        .await;
        assert_eq!(undeclared["ok"], false, "{undeclared}");
        assert_eq!(undeclared["code"], "elicitation_choice_not_offered");

        let checked = ok(
            &f.handler,
            &production_phone(),
            "consent.answer",
            json!({"elicitationId": id, "choiceId": "allow",
                "userPresence": "verified", "clientFeatures": ["option-presence"]}),
        )
        .await;
        assert_eq!(checked["ok"], true, "{checked}");
        assert_eq!(checked["elicitation"]["presence"], "verified");

        // Declining needs no check.
        let id = f.request(&requester, filing()).await;
        let declined = ok(
            &f.handler,
            &production_phone(),
            "consent.answer",
            json!({"elicitationId": id, "choiceId": "deny"}),
        )
        .await;
        assert_eq!(declined["ok"], true, "{declined}");
        assert!(declined["elicitation"].get("presence").is_none());
    }
}

#[tokio::test]
async fn both_prefrontal_spellings_file_module_consent_with_the_module_name_as_subject() {
    let f = Fixture::open(None).await;
    let provides = &ck_cingulate::manifest().capabilities.unwrap().provides;
    assert!(provides.iter().any(|c| c == "card-requester-prefrontal/v1"));

    for module_id in ["prefrontal", "prefrontal-core"] {
        let requester = own_route(module_id);
        let principal_label = format!("reserved:{module_id}");
        let id = f.request(&requester, filing()).await;

        let own = ok(
            &f.handler,
            &requester,
            "consent.get",
            json!({"elicitation_id": id}),
        )
        .await;
        assert_eq!(own["requester_label"], principal_label);
        assert_eq!(own["subject"], json!({"label": "Agent Coordination"}));
        assert_eq!(own["state"], "pending");
        assert!(own.get("expires_at_ms").is_none());
        assert!(own.get("expires_in_ms").is_none());

        for app in [paired_phone(), paired_desktop(), local_desktop()] {
            let served = ok(
                &f.handler,
                &app,
                "consent.get",
                json!({"elicitationId": id}),
            )
            .await;
            assert_eq!(served["requesterLabel"], principal_label);
            assert_eq!(served["requesterName"], "Agent Coordination");
            assert_eq!(served["subject"], json!({"label": "Agent Coordination"}));
            assert_eq!(served["requirePresence"], true);
            assert!(served.get("expiresAtMs").is_none());
        }

        // Other kinds keep their rules: flow_decision and tool_permission are
        // still not Prefrontal's, while flow_install and package are.
        f.unchanged_error(
            &requester,
            "consent.request",
            kind_body("flow_decision"),
            "elicitation_requester_refused",
        )
        .await;
        f.unchanged_error(
            &requester,
            "consent.request",
            kind_body("tool_permission"),
            "elicitation_requester_refused",
        )
        .await;
        f.request(&requester, package_body()).await;
    }
}

#[tokio::test]
async fn other_requesters_keep_their_existing_consent_rules() {
    let f = Fixture::open(None).await;

    for principal in ["reserved:basal", "reserved:claustrum", "reserved:callosum"] {
        f.unchanged_error(
            &stamp(principal),
            "consent.request",
            filing(),
            "elicitation_requester_refused",
        )
        .await;
    }

    // Astrocyte and Engram never needed a carried agent and still don't need
    // Prefrontal's route or presence rules, and keep their subject label.
    for (principal, subject_label) in [
        ("reserved:engram", "reserved:engram"),
        ("reserved:astrocyte", "reserved:astrocyte"),
        ("direct", "an unverified local process"),
    ] {
        let mut plain = filing();
        plain.as_object_mut().unwrap().remove("require_presence");
        plain.as_object_mut().unwrap().remove("dedup_key");
        let requester = stamp(principal);
        let id = f.request(&requester, plain).await;
        let card = ok(
            &f.handler,
            &requester,
            "consent.get",
            json!({"elicitation_id": id}),
        )
        .await;
        assert_eq!(card["subject"]["label"], subject_label, "{principal}");
    }

    // Carried-agent requesters still need a carried agent and keep their
    // presence behavior even when their option labels look like Prefrontal's.
    for principal in [
        "reserved:cerebellum",
        "reserved:plexus",
        "reserved:broca",
        "reserved:entorhinal",
        "reserved:colliculus",
    ] {
        f.unchanged_error(
            &stamp(principal),
            "consent.request",
            filing(),
            "elicitation_requester_refused",
        )
        .await;
        let carried = Stamp {
            carried_agent_id: "agent-alf".into(),
            ..stamp(principal)
        };
        let id = f.request(&carried, filing()).await;
        let card = ok(
            &f.handler,
            &carried,
            "consent.get",
            json!({"elicitation_id": id}),
        )
        .await;
        assert_eq!(card["subject"]["agent_id"], "agent-alf");
    }
}

async fn phone_get(f: &Fixture, id: &str) -> Value {
    let params = json!({"elicitationId": id});
    ok(&f.handler, &production_phone(), "consent.get", params).await
}

/// The filer's own recorded requests. It doesn't acknowledge answers, so the first card
/// is still kept, answered, when the module wants more under the same key.
#[tokio::test]
async fn recorded_requests_ask_again_when_a_module_wants_more() {
    let f = Fixture::open(None).await;
    let requester = own_route("prefrontal");
    let [first, more] = [
        include_str!("../fixtures/installed-module-cards-v1/filing-masking.json"),
        include_str!("../fixtures/installed-module-cards-v1/filing-more.json"),
    ]
    .map(|text| serde_json::from_str::<Value>(text).unwrap()["params"].clone());
    assert_eq!(first["dedup_key"], more["dedup_key"]);

    let allowed = f.request(&requester, first.clone()).await;
    let card = phone_get(&f, &allowed).await;
    for (served, filed) in [
        ("title", "title"),
        ("prompt", "prompt"),
        ("facts", "facts"),
        ("noAnswer", "no_answer"),
        ("requirePresence", "require_presence"),
    ] {
        assert_eq!(card[served], first[filed], "{served}");
    }
    assert!(card["prompt"].as_str().unwrap().contains('\n'));
    let answer = ok(
        &f.handler,
        &production_phone(),
        "consent.answer",
        json!({"elicitationId": allowed, "choiceId": "allow", "userPresence": "verified"}),
    )
    .await;
    assert_eq!(answer["ok"], true, "{answer}");

    let asked_again = f.request(&requester, more.clone()).await;
    assert_ne!(asked_again, allowed);
    let card = phone_get(&f, &asked_again).await;
    assert_eq!(
        (&card["state"], &card["prompt"]),
        (&json!("pending"), &more["prompt"])
    );

    // While a card is open, the newest request takes its place.
    let newest = f.request(&requester, first).await;
    assert_ne!(newest, asked_again);
    let replaced = phone_get(&f, &asked_again).await;
    assert_eq!(replaced["state"], "withdrawn");
}
