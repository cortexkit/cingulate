//! Cards with a button that opens a service's sign-in again: who may file one,
//! the change in place, the closing reason and what each reader gets.

use super::*;
use subc_protocol::scope::{
    FederatedAttributes, FederatedPeerClass, ParentState, ScopeAttributes, ScopeKind, ScopeStamp,
};

/// The module's own route: a reserved principal without any agent.
fn service() -> Stamp {
    stamp("reserved:plexus")
}

/// The same module, called on a session's scope.
fn scoped(kind: ScopeKind, attributes: ScopeAttributes) -> Stamp {
    let owner = if kind == ScopeKind::Federated {
        "callosum"
    } else {
        "prefrontal"
    };
    Stamp::from_bind(
        &RouteBindRequest::new(
            RouteHandle::detached(1, 1),
            RouteTarget::ManagementSurface {
                module_id: "cingulate".into(),
            },
            BindIdentity::new("test-harness", "untrusted-session"),
        )
        .with_principal(Principal::Reserved {
            module_id: "plexus".into(),
        })
        .with_scope(
            ScopeStamp::new(
                Principal::Reserved {
                    module_id: owner.into(),
                },
                "sc_invented",
                1,
                kind,
            )
            .with_attributes(attributes)
            .with_owner_authorized(true)
            .with_parent_state(Some(ParentState::Linked)),
        ),
    )
}

fn filing() -> Value {
    json!({
        "kind": "consent",
        "title": "Cloudflare needs more access",
        "prompt": "Cedar wants to use “Execute”. The sign-in at Cloudflare doesn't allow it yet.",
        "facts": [
            {"label": "Missing", "value": "workers:write"},
            {"label": "Counts for", "value": "Every Fonso that may use Cloudflare"}
        ],
        "options": [
            {"id": "not_now", "label": "Not now", "effect": "decline"},
            {"id": "dont_ask", "label": "Don't ask again", "effect": "decline"}
        ],
        "default": "not_now",
        "urgency": "normal",
        "dedup_key": "sign-in:cloudflare",
        "on_expiry": "deny",
        "material_damage": false,
        "scope": {"operation": "sign_in"},
        "late_execution": "notify_only",
        "target": {"kind": "service", "label": "Cloudflare"},
        "sign_in": {
            "label": "Add access…",
            "provider": "mcp",
            "id": "oauth:mcp:mcp.cloudflare.com-08594bff",
            "resource": "https://mcp.cloudflare.com/mcp",
            "scopes": ["account:read", "user:read", "workers:read", "workers:write"]
        }
    })
}

fn watch(f: &Fixture) -> mpsc::UnboundedReceiver<Value> {
    let (send, items) = mpsc::unbounded_channel();
    let handler = f.handler.clone();
    let request = br#"{"method":"consent.watch_pending","params":{}}"#;
    tokio::spawn(async move {
        handler
            .handle_watch_stamped(&paired_phone(), request, &OperatorWatch(send))
            .await
    });
    items
}

async fn app_get(f: &Fixture, app: &Stamp, id: &str) -> Value {
    ok(&f.handler, app, "consent.get", json!({"elicitationId": id})).await
}

async fn list(f: &Fixture, app: &Stamp) -> Value {
    ok(&f.handler, app, "consent.list_pending", json!({})).await
}

async fn read(f: &Fixture, id: &str) -> Value {
    ok(
        &f.handler,
        &service(),
        "consent.get",
        json!({"elicitation_id": id}),
    )
    .await
}

async fn close(f: &Fixture, id: &str) -> Value {
    ok(
        &f.handler,
        &service(),
        "consent.withdraw",
        json!({"elicitation_id": id, "reason": "access_added"}),
    )
    .await
}

/// Notices queued for people, with their delivery state.
fn notices(f: &Fixture) -> Vec<(String, String)> {
    let db = f.db();
    let mut stmt = db
        .prepare("SELECT elicitation_id, purpose FROM access_notices ORDER BY rowid")
        .unwrap();
    let rows = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap();
    rows.map(Result::unwrap).collect()
}

#[tokio::test]
async fn only_the_service_modules_own_route_may_file_a_sign_in_card() {
    let f = Fixture::open(Some("m1")).await;
    for requester in [
        direct(),
        stamp("reserved:astrocyte"),
        Stamp {
            carried_agent_id: "agent-alf".into(),
            ..stamp("reserved:cerebellum")
        },
        stamp("reserved:basal"),
    ] {
        let message = f
            .unchanged_error(
                &requester,
                "consent.request",
                filing(),
                "elicitation_requester_refused",
            )
            .await;
        assert!(message.contains("may not file sign_in"), "{message}");
    }

    // Each scope is an owner of its own, so each agent would get its own card.
    for route in [
        carrier(),
        scoped(
            ScopeKind::Head,
            ScopeAttributes::new().with_agent_id(Some("agent-alf".into())),
        ),
        scoped(ScopeKind::Head, ScopeAttributes::new()),
        scoped(ScopeKind::Worker, ScopeAttributes::new()),
        scoped(
            ScopeKind::Federated,
            ScopeAttributes::new().with_federated(Some(FederatedAttributes::new(
                FederatedPeerClass::Computer,
                "a".repeat(32),
                "pairing-invented-1".into(),
                "Juniper".into(),
            ))),
        ),
    ] {
        let message = f
            .unchanged_error(
                &route,
                "consent.request",
                filing(),
                "elicitation_requester_refused",
            )
            .await;
        assert_eq!(
            message,
            "file a card with sign_in from the module's own route, without an agent's scope"
        );
    }

    // The module's other cards still need an agent.
    let mut ordinary = filing();
    ordinary.as_object_mut().unwrap().remove("sign_in");
    f.unchanged_error(
        &service(),
        "consent.request",
        ordinary.clone(),
        "elicitation_requester_refused",
    )
    .await;
    f.request(&carrier(), ordinary).await;
    f.request(&service(), filing()).await;
}

#[tokio::test]
async fn every_app_and_the_requester_read_the_button_as_filed() {
    let f = Fixture::open(Some("m1")).await;
    let id = f.request(&service(), filing()).await;
    for app in [paired_phone(), paired_desktop(), local_desktop()] {
        let card = app_get(&f, &app, &id).await;
        assert_eq!(card["signIn"], filing()["sign_in"]);
        assert_eq!(card["requesterName"], "Service Connections");
        assert_eq!(card["subject"], json!({"label": "Service Connections"}));
        assert!(card.get("sign_in").is_none());
        assert_eq!(list(&f, &app).await["records"], json!([card]));
    }
    let own = read(&f, &id).await;
    assert_eq!(own["sign_in"], filing()["sign_in"]);
    assert!(own.get("signIn").is_none());
}

#[tokio::test]
async fn a_changed_text_or_button_updates_the_pending_card_in_place() {
    let f = Fixture::open(Some("m1")).await;
    let mut items = watch(&f);
    assert_eq!(next_operator_item(&mut items).await["type"], "reread");
    let id = f.request(&service(), filing()).await;
    next_operator_item(&mut items).await;
    let mut body = filing();
    for (member, key, value) in [
        ("title", "title", json!("Cloudflare needs even more access")),
        ("prompt", "prompt", json!("Cedar wants to use “Deploy”.")),
        (
            "facts",
            "facts",
            json!([{"label": "Missing", "value": "workers:write, d1:write"}]),
        ),
        (
            "sign_in",
            "signIn",
            json!({
                "label": "Add more access…", "provider": "mcp",
                "id": "oauth:mcp:mcp.cloudflare.com-1", "resource": "https://mcp.cloudflare.com/v2",
                "scopes": ["d1:write", "account:read"]
            }),
        ),
    ] {
        let revision = list(&f, &paired_phone()).await["revision"].clone();
        body[member] = value.clone();
        assert_eq!(f.request(&service(), body.clone()).await, id, "{member}");
        let item = next_operator_item(&mut items).await;
        assert_eq!(item["type"], "changed", "{member}");
        assert_eq!(item["card"]["elicitationId"], id, "{member}");
        assert_eq!(item["card"][key], value, "{member}");
        assert_eq!(item["card"]["state"], "pending", "{member}");
        assert_eq!(item["card"], app_get(&f, &paired_phone(), &id).await);
        let after = list(&f, &paired_phone()).await;
        assert_ne!(after["revision"], revision, "{member}");
        assert_eq!(after["records"], json!([item["card"]]), "{member}");
        assert_eq!(read(&f, &id).await[member], value, "{member}");
    }
    assert_eq!(f.counts(), (1, 0));
}

#[tokio::test]
async fn a_card_shows_the_fonso_it_names_and_stays_the_modules_own() {
    let f = Fixture::open(Some("m1")).await;
    let known = |name: &str| {
        *f.resolver.reply.lock().unwrap() = Some(Ok(Some(ResolvedAgent {
            name: Some(name.into()),
            retired: false,
        })));
    };
    let asked_by = |agent: &str| {
        let mut body = filing();
        body["asked_by"] = json!({"agent_id": agent});
        body
    };
    let fonso =
        |agent: &str, label: &str| json!({"agentId": agent, "headAgentId": agent, "label": label});

    known("Cedar");
    let id = f.request(&service(), asked_by("agent-cedar")).await;
    let queued = notices(&f);
    let card = app_get(&f, &paired_phone(), &id).await;
    assert_eq!(card["subject"], fonso("agent-cedar", "Cedar"));
    assert_eq!(card["requesterName"], "Service Connections");
    assert!(card.get("askedBy").is_none());

    // A name that can't be looked up now doesn't take away the one on the card.
    *f.resolver.reply.lock().unwrap() = Some(Err("offline".into()));
    assert_eq!(f.request(&service(), asked_by("agent-cedar")).await, id);
    let card = app_get(&f, &paired_phone(), &id).await;
    assert_eq!(card["subject"], fonso("agent-cedar", "Cedar"));

    // The next Fonso doesn't inherit it.
    assert_eq!(f.request(&service(), asked_by("agent-birch")).await, id);
    let card = app_get(&f, &paired_phone(), &id).await;
    assert_eq!(card["subject"], fonso("agent-birch", "Service Connections"));

    *f.resolver.reply.lock().unwrap() = Some(Ok(Some(ResolvedAgent {
        name: Some("Birch".into()),
        retired: true,
    })));
    assert_eq!(f.request(&service(), asked_by("agent-birch")).await, id);
    let card = app_get(&f, &paired_phone(), &id).await;
    assert_eq!(card["subject"], json!({"label": "Service Connections"}));
    assert_eq!(notices(&f), queued);

    // It stays the module's card: its own route closes it.
    assert_eq!(close(&f, &id).await["state"], "withdrawn");
}

#[tokio::test]
async fn a_change_in_place_tells_nobody_again() {
    let f = Fixture::open(Some("m1")).await;
    let id = f.request(&service(), filing()).await;
    let queued = notices(&f);
    assert_eq!(queued, [(id.clone(), "escalated".to_owned())]);
    let mut body = filing();
    body["facts"][0]["value"] = json!("workers:write, d1:write");
    body["sign_in"]["scopes"] = json!(["workers:write", "d1:write"]);
    assert_eq!(f.request(&service(), body).await, id);
    assert_eq!(notices(&f), queued);
}

#[tokio::test]
async fn other_changes_replace_the_card() {
    let f = Fixture::open(Some("m1")).await;
    let mut current = f.request(&service(), filing()).await;
    let mut body = filing();
    for (pointer, value) in [
        ("/options/1/detail", json!("Fonsos then see fewer tools.")),
        ("/options/1/label", json!("Never ask again")),
        ("/target/label", json!("Cloudflare Workers")),
        ("/scope", json!({"operation": "other"})),
        ("/urgency", json!("high")),
    ] {
        let (parent, member) = pointer.rsplit_once('/').unwrap();
        body.pointer_mut(parent).unwrap()[member] = value;
        let next = f.request(&service(), body.clone()).await;
        assert_ne!(next, current, "{pointer}");
        let old = app_get(&f, &paired_phone(), &current).await;
        assert_eq!(old["state"], "withdrawn", "{pointer}");
        assert!(old.get("withdrawnReason").is_none(), "{pointer}");
        current = next;
    }
}

#[test]
fn adding_or_removing_the_button_replaces_the_card() {
    // The module's own route can't file such a card without the button, so the
    // two filings meet only in the store.
    let f = Fixture::unopened();
    let (store, _) = ConsentStore::open(&f.descriptor, 1_000).unwrap();
    let identity = cingulate_store::RequestIdentity {
        owner: "service".into(),
        requester: "reserved:plexus".into(),
        subject: cingulate_store::Subject {
            agent_id: None,
            head_agent_id: String::new(),
            label: "Service Connections".into(),
            via_worker: false,
            worker_title: None,
            federated: None,
        },
        resolved_name: None,
        asker: None,
        head: None,
        quick_session: false,
        project_id: None,
    };
    let file = |body: Value| {
        let request = cingulate_decode::ConsentRequest::decode(body).unwrap();
        store.create(&identity, request, 1_000).unwrap()
    };
    let mut ordinary = filing();
    ordinary.as_object_mut().unwrap().remove("sign_in");
    let first = file(filing());
    let removed = file(ordinary.clone());
    assert!(removed.created);
    assert_eq!(
        removed.settlements[0].elicitation_id,
        first.record.elicitation_id
    );
    let added = file(filing());
    assert!(added.created);
    assert_eq!(
        added.settlements[0].elicitation_id,
        removed.record.elicitation_id
    );
    // Without the button on both sides, a changed text still gets a new card.
    let ordinary_card = file(ordinary.clone());
    ordinary["prompt"] = json!("Another question?");
    let changed = file(ordinary);
    assert!(changed.created);
    assert_eq!(
        changed.settlements[0].elicitation_id,
        ordinary_card.record.elicitation_id
    );
}

#[tokio::test]
async fn an_ordinary_card_with_a_new_text_is_still_replaced() {
    let f = Fixture::open(Some("m1")).await;
    for (member, value) in [
        ("title", json!("Another title")),
        ("prompt", json!("Another question?")),
        ("facts", json!([{"label": "Missing", "value": "nothing"}])),
    ] {
        let mut body = body();
        body["dedup_key"] = json!(member);
        let first = f.request(&direct(), body.clone()).await;
        body[member] = value;
        assert_ne!(f.request(&direct(), body).await, first, "{member}");
        assert_eq!(f.get(&first).await["state"], "withdrawn", "{member}");
    }
}

#[tokio::test]
async fn closing_with_access_added_is_shown_to_apps_and_the_requester() {
    let f = Fixture::open(Some("m1")).await;
    let id = f.request(&service(), filing()).await;
    let mut items = watch(&f);
    assert_eq!(next_operator_item(&mut items).await["type"], "reread");
    let closed = close(&f, &id).await;
    assert_eq!(closed["state"], "withdrawn");
    assert_eq!(closed["withdrawn_reason"], "access_added");
    let item = next_operator_item(&mut items).await;
    assert_eq!(item["type"], "changed");
    assert_eq!(item["card"]["state"], "withdrawn");
    assert_eq!(item["card"]["withdrawnReason"], "access_added");
    for app in [paired_phone(), paired_desktop(), local_desktop()] {
        let card = app_get(&f, &app, &id).await;
        assert_eq!(card["withdrawnReason"], "access_added");
        assert_eq!(card["signIn"], filing()["sign_in"]);
    }
    // A late answer brings the settled card along.
    let late = ok(
        &f.handler,
        &paired_phone(),
        "consent.answer",
        json!({"elicitationId": id, "choiceId": "not_now"}),
    )
    .await;
    assert_eq!(late["ok"], false);
    assert_eq!(late["elicitation"]["withdrawnReason"], "access_added");

    // A second close returns the same card, with or without the reason.
    let rows = f.rows();
    assert_eq!(close(&f, &id).await, closed);
    let plain = ok(
        &f.handler,
        &service(),
        "consent.withdraw",
        json!({"elicitation_id": id}),
    )
    .await;
    assert_eq!(plain, closed);
    assert_eq!(f.rows(), rows);
}

#[tokio::test]
async fn a_later_reason_never_changes_a_settled_card() {
    let f = Fixture::open(Some("m1")).await;
    let id = f.request(&service(), filing()).await;
    let plain = ok(
        &f.handler,
        &service(),
        "consent.withdraw",
        json!({"elicitation_id": id}),
    )
    .await;
    assert!(plain.get("withdrawn_reason").is_none());
    assert_eq!(close(&f, &id).await, plain);
    assert!(app_get(&f, &paired_phone(), &id)
        .await
        .get("withdrawnReason")
        .is_none());

    let id = f.request(&service(), filing()).await;
    assert_eq!(f.answer(&id, "dont_ask").await["ok"], true);
    let answered = read(&f, &id).await;
    assert_eq!(answered["answered_choice_id"], "dont_ask");
    assert_eq!(close(&f, &id).await, answered);

    // Past its deadline a card has expired, whatever the requester says then.
    let mut body = filing();
    body["expires_in_ms"] = json!(10);
    let id = f.request(&service(), body).await;
    f.clock.set(1_010);
    let expired = close(&f, &id).await;
    assert_eq!(expired["state"], "expired");
    assert!(expired.get("withdrawn_reason").is_none());
}

#[tokio::test]
async fn a_card_without_sign_in_refuses_access_added_and_every_card_an_unknown_reason() {
    let f = Fixture::open(Some("m1")).await;
    let id = f.request(&service(), filing()).await;
    for (reason, message) in [
        (
            json!("preview_unavailable"),
            "reason must be access_added, person_stopped or omitted",
        ),
        (
            json!("Access_added"),
            "reason must be access_added, person_stopped or omitted",
        ),
        (
            json!(""),
            "reason must be access_added, person_stopped or omitted",
        ),
        (json!(true), "reason must be a string"),
        (Value::Null, "reason must be a string"),
    ] {
        let refused = f
            .unchanged_error(
                &service(),
                "consent.withdraw",
                json!({"elicitation_id": id, "reason": reason}),
                "elicitation_invalid_request",
            )
            .await;
        assert!(refused.contains(message), "{refused}");
    }
    let ordinary = f.request(&direct(), body()).await;
    let params = json!({"elicitation_id": ordinary, "reason": "access_added"});
    let refused = f
        .unchanged_error(
            &direct(),
            "consent.withdraw",
            params.clone(),
            "elicitation_invalid_request",
        )
        .await;
    assert!(
        refused.contains("requires a card with sign_in"),
        "{refused}"
    );
    // The same refusal once the card is answered.
    f.answer(&ordinary, "deny").await;
    f.unchanged_error(
        &direct(),
        "consent.withdraw",
        params,
        "elicitation_invalid_request",
    )
    .await;
}

#[tokio::test]
async fn apps_never_read_why_approvals_closed_a_card_itself() {
    let mut f = Fixture::open(Some("m1")).await;
    let mut lost = body();
    lost["transient_preview"] = json!({"label": "Draft", "text": "Hello"});
    let id = f.request(&direct(), lost).await;
    f.reopen(Some("m1")).await;
    let own = f.get(&id).await;
    assert_eq!(own["withdrawn_reason"], "preview_unavailable");
    let card = ok(
        &f.handler,
        &paired_phone(),
        "consent.get",
        json!({"elicitationId": id, "clientFeatures": ["transient-preview"]}),
    )
    .await;
    assert_eq!(card["state"], "withdrawn");
    assert!(!card.to_string().contains("preview_unavailable"), "{card}");
    assert!(card.get("withdrawnReason").is_none());
}

#[tokio::test]
async fn both_answers_decline_without_a_check() {
    let f = Fixture::open(Some("m1")).await;
    for app in [paired_phone(), paired_desktop(), local_desktop()] {
        for choice in ["not_now", "dont_ask"] {
            let id = f.request(&service(), filing()).await;
            let reply = ok(
                &f.handler,
                &app,
                "consent.answer",
                json!({"elicitationId": id, "choiceId": choice}),
            )
            .await;
            assert_eq!(reply["ok"], true, "{reply}");
            assert_eq!(reply["elicitation"]["state"], "answered");
            let own = read(&f, &id).await;
            assert_eq!(own["answered_choice_id"], choice);
            assert!(own.get("presence").is_none());
        }
    }
}

#[tokio::test]
async fn a_restart_keeps_the_card_and_its_button() {
    let mut f = Fixture::open(Some("m1")).await;
    let id = f.request(&service(), filing()).await;
    let before = app_get(&f, &paired_phone(), &id).await;
    f.reopen(Some("m1")).await;
    assert_eq!(app_get(&f, &paired_phone(), &id).await, before);
    assert_eq!(before["signIn"], filing()["sign_in"]);
    // The change in place still finds the card.
    let mut body = filing();
    body["sign_in"]["scopes"] = json!(["workers:write"]);
    assert_eq!(f.request(&service(), body).await, id);
}

fn recorded(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

/// Files the recorded requests one after the other and returns the id of the one card
/// that they file and change. After each, every app reads exactly what was filed.
async fn file_as_one_card(f: &Fixture, requests: &[&str]) -> String {
    let mut ids = Vec::new();
    for request in requests {
        let request = recorded(request);
        assert_eq!(request["method"], "consent.request");
        let reply = ok(
            &f.handler,
            &service(),
            "consent.request",
            request["params"].clone(),
        )
        .await;
        let id = reply["elicitation_id"].as_str().unwrap().to_owned();
        for app in [&local_desktop(), &paired_phone()] {
            let card = app_get(f, app, &id).await;
            assert_eq!(card["state"], "pending");
            // Nobody knows the agent's name in this test, so the module's name stays.
            assert_eq!(card["subject"]["label"], "Service Connections");
            let asked_by = &request["params"]["asked_by"]["agent_id"];
            assert_eq!(&card["subject"]["agentId"], asked_by);
            for (served, filed) in [
                ("title", "title"),
                ("target", "target"),
                ("prompt", "prompt"),
                ("facts", "facts"),
                ("signIn", "sign_in"),
            ] {
                assert_eq!(card[served], request["params"][filed], "{served}");
            }
        }
        ids.push(id);
    }
    assert!(ids.iter().all(|id| *id == ids[0]), "one card: {ids:?}");
    ids.remove(0)
}

/// The filing module's own recorded requests, in the order in which they are sent.
#[tokio::test]
async fn the_modules_recorded_requests_file_change_and_close_one_card() {
    let f = Fixture::open(Some("m1")).await;
    let id = file_as_one_card(
        &f,
        &[
            include_str!("../fixtures/service-more-access-v1/card-filed.json"),
            include_str!("../fixtures/service-more-access-v1/card-signed-in-without.json"),
            include_str!("../fixtures/service-more-access-v1/card-extended.json"),
        ],
    )
    .await;

    let close = recorded(include_str!(
        "../fixtures/service-more-access-v1/card-closed-access-added.json"
    ));
    assert_eq!(close["params"]["elicitation_id"], id.as_str());
    let closed = ok(
        &f.handler,
        &service(),
        close["method"].as_str().unwrap(),
        close["params"].clone(),
    )
    .await;
    assert_eq!(closed["state"], "withdrawn");
    let card = app_get(&f, &paired_phone(), &id).await;
    assert_eq!(card["withdrawnReason"], "access_added");
}

/// The module's store was restored from a backup and has forgotten its request. It asks
/// anew under the same key, and the person sees one card.
#[tokio::test]
async fn a_request_that_the_module_forgot_leaves_one_card_and_is_told_apart() {
    let f = Fixture::open(Some("m1")).await;
    let filed = recorded(include_str!(
        "../fixtures/service-more-access-v1/card-filed.json"
    ));
    let first = filed["params"].clone();
    let forgotten = f.request(&service(), first.clone()).await;
    let read_back = read(&f, &forgotten).await;
    assert_eq!(read_back["scope"], first["scope"]);
    assert!(first["scope"]["request_id"].is_string());

    let mut again = first.clone();
    again["scope"]["request_id"] = json!("access-1111111111111111");
    let id = f.request(&service(), again.clone()).await;
    assert_ne!(id, forgotten);
    assert_eq!(read(&f, &forgotten).await["state"], "withdrawn");
    let shown = list(&f, &paired_phone()).await;
    let shown = shown["records"].as_array().unwrap();
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0]["elicitationId"], id);
    assert_eq!(f.request(&service(), again.clone()).await, id);

    let by_key = || async {
        let key = json!({"dedup_key": first["dedup_key"]});
        ok(&f.handler, &service(), "consent.get", key).await
    };
    let declined = json!({"elicitationId": id, "choiceId": first["default"]});
    ok(&f.handler, &paired_phone(), "consent.answer", declined).await;
    let answered = by_key().await;
    assert_eq!(answered["elicitation_id"], id);
    assert_eq!(answered["state"], "answered");
    assert_eq!(answered["scope"], again["scope"]);
    assert!(answered["created_at_ms"].is_i64());

    again["scope"]["request_id"] = json!("access-2222222222222222");
    let newest = f.request(&service(), again.clone()).await;
    let open = by_key().await;
    assert_eq!(open["elicitation_id"], newest);
    assert_eq!(open["scope"], again["scope"]);
}

/// The same for sign-ins at Google and Slack, whose button has no address.
#[tokio::test]
async fn recorded_requests_for_google_and_slack_file_change_and_close_a_card() {
    let f = Fixture::open(Some("m1")).await;
    let id = file_as_one_card(
        &f,
        &[
            include_str!("../fixtures/service-more-access-google-v1/card-filed.json"),
            include_str!("../fixtures/service-more-access-google-v1/card-extended.json"),
            include_str!("../fixtures/service-more-access-google-v1/card-signed-in-without.json"),
        ],
    )
    .await;
    let close = recorded(include_str!(
        "../fixtures/service-more-access-google-v1/card-closed-access-added.json"
    ));
    assert_eq!(close["params"]["elicitation_id"], id.as_str());
    let method = close["method"].as_str().unwrap();
    let closed = ok(&f.handler, &service(), method, close["params"].clone()).await;
    assert_eq!(closed["withdrawn_reason"], "access_added");

    for first in [
        include_str!("../fixtures/service-more-access-google-v1/card-after-google-filed.json"),
        include_str!("../fixtures/service-more-access-google-v1/card-filed-slack.json"),
    ] {
        file_as_one_card(&f, &[first]).await;
    }
}

/// A service can leave out a tool that the sign-in doesn't allow. What is missing is then named
/// in the words of the service's page, plain text with spaces, not as a permission.
#[tokio::test]
async fn recorded_requests_for_a_tool_that_the_service_hides_change_one_card() {
    let f = Fixture::open(Some("m1")).await;
    file_as_one_card(
        &f,
        &[
            include_str!("../fixtures/service-more-access-v1/card-hidden-tool-filed.json"),
            include_str!("../fixtures/service-more-access-v1/card-hidden-tool-not-ticked.json"),
            include_str!("../fixtures/service-more-access-v1/card-hidden-tool-extended.json"),
            include_str!("../fixtures/service-more-access-v1/card-hidden-tool-one-left.json"),
        ],
    )
    .await;

    let f = Fixture::open(Some("m1")).await;
    file_as_one_card(
        &f,
        &[include_str!(
            "../fixtures/service-more-access-v1/card-hidden-tool-and-permission.json"
        )],
    )
    .await;
}

fn google_filing() -> Value {
    let mut body = filing();
    body["title"] = json!("Gmail needs more access");
    body["prompt"] =
        json!("Cedar wants to use “Send email”. The Google sign-in doesn't allow it yet.");
    body["facts"] = json!([{"label": "Missing", "value": "gmail.modify"}]);
    body["sign_in"] = json!({
        "label": "Add permission…",
        "provider": "google-workspace",
        "id": "oauth:google-workspace",
        "scopes": ["https://www.googleapis.com/auth/gmail.modify"]
    });
    body["dedup_key"] = json!("sign-in:oauth:google-workspace");
    body["target"] = json!({"kind": "service", "label": "Gmail"});
    body
}

fn slack_filing() -> Value {
    let mut body = filing();
    body["title"] = json!("Slack needs more access");
    body["prompt"] =
        json!("Cedar wants to post a message. The Slack sign-in doesn't allow it yet.");
    body["facts"] = json!([{"label": "Missing", "value": "chat:write"}]);
    body["sign_in"] = json!({
        "label": "Add permission…",
        "provider": "slack",
        "id": "oauth:slack:acme",
        "scopes": ["chat:write"]
    });
    body["dedup_key"] = json!("sign-in:oauth:slack:acme");
    body["target"] = json!({"kind": "service", "label": "Slack"});
    body
}

fn assert_no_resource(sign_in: &Value) {
    assert!(
        sign_in.is_object() && sign_in.get("resource").is_none(),
        "resource must be left out, got {sign_in}"
    );
}

#[tokio::test]
async fn google_and_slack_sign_in_cards_are_served_and_updated_without_resource() {
    let f = Fixture::open(Some("m1")).await;
    let mut items = watch(&f);
    assert_eq!(next_operator_item(&mut items).await["type"], "reread");

    let google = google_filing();
    let id = f.request(&service(), google.clone()).await;
    let filed_item = next_operator_item(&mut items).await;
    assert_eq!(filed_item["type"], "changed");
    assert_eq!(filed_item["card"]["signIn"], google["sign_in"]);
    assert_no_resource(&filed_item["card"]["signIn"]);

    for app in [paired_phone(), paired_desktop(), local_desktop()] {
        let card = app_get(&f, &app, &id).await;
        assert_eq!(card["signIn"], google["sign_in"]);
        assert_no_resource(&card["signIn"]);
        assert_eq!(card, filed_item["card"]);
        assert_eq!(list(&f, &app).await["records"], json!([card]));
    }
    assert_eq!(read(&f, &id).await["sign_in"], google["sign_in"]);
    assert_no_resource(&read(&f, &id).await["sign_in"]);

    // A scope added to the button updates the card under the same id, still
    // without a resource and without telling anyone again.
    let notices = f.notice_keys();
    let mut extended = google.clone();
    extended["sign_in"]["scopes"]
        .as_array_mut()
        .unwrap()
        .push(json!("https://www.googleapis.com/auth/gmail.labels"));
    assert_eq!(f.request(&service(), extended.clone()).await, id);
    let changed_item = next_operator_item(&mut items).await;
    assert_eq!(changed_item["type"], "changed");
    assert_eq!(changed_item["card"]["signIn"], extended["sign_in"]);
    assert_no_resource(&changed_item["card"]["signIn"]);
    assert_eq!(f.notice_keys(), notices);
    assert_eq!(
        app_get(&f, &paired_phone(), &id).await,
        changed_item["card"]
    );

    // Closing with access_added reports the reason and still carries the button
    // without a resource, on the watch item and on later reads.
    let closed = close(&f, &id).await;
    assert_eq!(closed["state"], "withdrawn");
    assert_eq!(closed["withdrawn_reason"], "access_added");
    assert_no_resource(&closed["sign_in"]);
    let closed_item = next_operator_item(&mut items).await;
    assert_eq!(closed_item["type"], "changed");
    assert_eq!(closed_item["card"]["state"], "withdrawn");
    assert_eq!(closed_item["card"]["withdrawnReason"], "access_added");
    assert_eq!(closed_item["card"]["signIn"], extended["sign_in"]);
    assert_no_resource(&closed_item["card"]["signIn"]);
    assert_eq!(app_get(&f, &paired_phone(), &id).await, closed_item["card"]);

    // Slack with a label in its id, and Slack with the bare id.
    for slack in [slack_filing(), {
        let mut body = slack_filing();
        body["sign_in"]["id"] = json!("oauth:slack");
        body["dedup_key"] = json!("sign-in:oauth:slack");
        body
    }] {
        let slack_id = f.request(&service(), slack.clone()).await;
        for app in [paired_phone(), paired_desktop(), local_desktop()] {
            let card = app_get(&f, &app, &slack_id).await;
            assert_eq!(card["signIn"], slack["sign_in"]);
            assert_no_resource(&card["signIn"]);
        }
        assert_no_resource(&read(&f, &slack_id).await["sign_in"]);
        let closed = close(&f, &slack_id).await;
        assert_eq!(closed["withdrawn_reason"], "access_added");
    }
}

#[tokio::test]
async fn google_and_slack_sign_in_rules_refuse_through_the_handler() {
    let f = Fixture::open(Some("m1")).await;
    let with = |base: Value, member: &str, value: Value| {
        let mut body = base;
        body["sign_in"][member] = value;
        body
    };
    let google = google_filing();
    let slack = slack_filing();
    let google_id = vault_id_message("google-workspace");
    let slack_id = vault_id_message("slack");
    let numbered = |count: usize| -> Vec<String> { (0..count).map(|i| format!("s{i}")).collect() };

    for (name, body, message) in [
        (
            "google with resource",
            with(google.clone(), "resource", json!("https://mail.google.com/mail")),
            "sign_in.resource is only for provider mcp".to_owned(),
        ),
        (
            "slack with resource",
            with(slack.clone(), "resource", json!("https://slack.com/api")),
            "sign_in.resource is only for provider mcp".to_owned(),
        ),
        (
            "google with null resource",
            with(google.clone(), "resource", Value::Null),
            "sign_in.resource is only for provider mcp".to_owned(),
        ),
        (
            "google id of slack",
            with(google.clone(), "id", json!("oauth:slack")),
            google_id.clone(),
        ),
        (
            "google id with x suffix",
            with(google.clone(), "id", json!("oauth:google-workspacex")),
            google_id.clone(),
        ),
        (
            "google id with trailing colon",
            with(google.clone(), "id", json!("oauth:google-workspace:")),
            google_id.clone(),
        ),
        (
            "google id of mcp",
            with(google.clone(), "id", json!("oauth:mcp:mail")),
            google_id.clone(),
        ),
        (
            "slack id of google",
            with(slack.clone(), "id", json!("oauth:google-workspace")),
            slack_id.clone(),
        ),
        (
            "slack id with trailing colon",
            with(slack.clone(), "id", json!("oauth:slack:")),
            slack_id.clone(),
        ),
        (
            "google 65 scopes",
            with(google.clone(), "scopes", json!(numbered(65))),
            "sign_in.scopes must be an array of 1 to 64 strings".to_owned(),
        ),
        (
            "slack 65 scopes",
            with(slack.clone(), "scopes", json!(numbered(65))),
            "sign_in.scopes must be an array of 1 to 64 strings".to_owned(),
        ),
        (
            "google unknown member",
            with(google.clone(), "replace", json!(true)),
            "sign_in must be an object with exactly label, provider, id and scopes, plus resource for mcp"
                .to_owned(),
        ),
    ] {
        let got = f
            .unchanged_error(
                &service(),
                "consent.request",
                body,
                "elicitation_invalid_request",
            )
            .await;
        assert_eq!(got, message, "{name}");
    }

    // mcp without a resource is still refused with the mcp shape message.
    let mut mcp_without_resource = filing();
    mcp_without_resource["sign_in"]
        .as_object_mut()
        .unwrap()
        .remove("resource");
    let got = f
        .unchanged_error(
            &service(),
            "consent.request",
            mcp_without_resource,
            "elicitation_invalid_request",
        )
        .await;
    assert_eq!(
        got,
        "sign_in must be an object with exactly label, provider, id, resource and scopes"
    );

    // 64 scopes pass through the handler; 65 just failed above.
    let mut sixty_four = google.clone();
    sixty_four["sign_in"]["scopes"] = json!(numbered(64));
    f.request(&service(), sixty_four).await;

    // Only Service Connections on its own route may file these cards, and they
    // cannot carry card picks or offer an option that allows.
    for stamp in [direct(), carrier()] {
        f.unchanged_error(
            &stamp,
            "consent.request",
            google.clone(),
            "elicitation_requester_refused",
        )
        .await;
    }
    let mut scoped = google.clone();
    scoped["card_picks"] = json!({"sections": []});
    f.unchanged_error(
        &service(),
        "consent.request",
        scoped,
        "elicitation_invalid_request",
    )
    .await;
    let mut grant_option = google.clone();
    grant_option["options"][1]["effect"] = json!("grant");
    f.unchanged_error(
        &service(),
        "consent.request",
        grant_option,
        "elicitation_invalid_request",
    )
    .await;
}

fn vault_id_message(provider: &str) -> String {
    format!(
        "sign_in.id must be oauth:{provider} or oauth:{provider}:<label> with a nonempty label, at most 200 printable ASCII characters without space"
    )
}

#[tokio::test]
async fn an_older_stored_sign_in_card_still_loads_with_its_resource() {
    let mut f = Fixture::open(Some("m1")).await;
    let id = f.request(&service(), filing()).await;

    // Rewrite the stored record to the exact shape an older version persisted,
    // with `sign_in.resource` as a plain string member.
    let old_sign_in: Value = serde_json::from_str(
        r#"{"label":"Add access…","provider":"mcp","id":"oauth:mcp:mcp.cloudflare.com-08594bff","resource":"https://mcp.cloudflare.com/mcp","scopes":["account:read","user:read"]}"#,
    )
    .unwrap();
    let stored: String = f
        .db()
        .query_row(
            "SELECT record_json FROM elicitation_records WHERE elicitation_id=?1",
            [&id],
            |row| row.get(0),
        )
        .unwrap();
    let mut record: Value = serde_json::from_str(&stored).unwrap();
    record["request"]["sign_in"] = old_sign_in.clone();
    let record_text = serde_json::to_string(&record).unwrap();
    f.db()
        .execute(
            "UPDATE elicitation_records SET record_json=?2 WHERE elicitation_id=?1",
            rusqlite::params![id, record_text],
        )
        .unwrap();

    // Drop all in-memory state and read the old card from the store.
    f.reopen(Some("m1")).await;
    for app in [paired_phone(), paired_desktop(), local_desktop()] {
        let card = app_get(&f, &app, &id).await;
        assert_eq!(card["signIn"], old_sign_in);
        assert_eq!(
            card["signIn"]["resource"],
            json!("https://mcp.cloudflare.com/mcp")
        );
        assert_eq!(list(&f, &app).await["records"], json!([card]));
    }
    assert_eq!(read(&f, &id).await["sign_in"], old_sign_in);
    let persisted: String = f
        .db()
        .query_row(
            "SELECT record_json FROM elicitation_records WHERE elicitation_id=?1",
            [&id],
            |row| row.get(0),
        )
        .unwrap();
    assert!(persisted.contains("\"resource\":\"https://mcp.cloudflare.com/mcp\""));

    // The old card still updates in place and closes with access_added.
    let mut changed = filing();
    changed["sign_in"]["scopes"] = json!(["account:read", "user:read", "workers:write"]);
    assert_eq!(f.request(&service(), changed).await, id);
    let closed = close(&f, &id).await;
    assert_eq!(closed["withdrawn_reason"], "access_added");
    assert_eq!(
        closed["sign_in"]["resource"],
        json!("https://mcp.cloudflare.com/mcp")
    );
}

#[tokio::test]
async fn a_google_card_keeps_its_stored_form_across_a_restart() {
    let mut f = Fixture::open(Some("m1")).await;
    let google = google_filing();
    let id = f.request(&service(), google.clone()).await;
    let before = app_get(&f, &paired_phone(), &id).await;

    f.reopen(Some("m1")).await;
    let after = app_get(&f, &paired_phone(), &id).await;
    assert_eq!(after, before);
    assert_no_resource(&after["signIn"]);
    assert_eq!(list(&f, &paired_phone()).await["records"], json!([after]));
    assert_no_resource(&read(&f, &id).await["sign_in"]);

    // Change in place still finds the stored card after the restart.
    let mut extended = google.clone();
    extended["sign_in"]["scopes"] = json!([
        "https://www.googleapis.com/auth/gmail.modify",
        "https://www.googleapis.com/auth/gmail.labels"
    ]);
    assert_eq!(f.request(&service(), extended.clone()).await, id);
    let updated = app_get(&f, &paired_phone(), &id).await;
    assert_eq!(updated["signIn"], extended["sign_in"]);
    assert_no_resource(&updated["signIn"]);
    assert_no_resource(&read(&f, &id).await["sign_in"]);
}
