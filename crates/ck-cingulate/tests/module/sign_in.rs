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
        "prefrontal-core"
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
async fn a_change_in_place_tells_nobody_again() {
    let f = Fixture::open(Some("m1")).await;
    let id = f.request(&service(), filing()).await;
    let pointers = f.payloads();
    assert_eq!(pointers.len(), 1, "a new card is announced once");
    let queued = notices(&f);
    assert_eq!(queued, [(id.clone(), "escalated".to_owned())]);
    let mut body = filing();
    body["facts"][0]["value"] = json!("workers:write, d1:write");
    body["sign_in"]["scopes"] = json!(["workers:write", "d1:write"]);
    assert_eq!(f.request(&service(), body).await, id);
    assert_eq!(f.payloads(), pointers);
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
async fn only_access_added_on_a_sign_in_card_is_a_reason() {
    let f = Fixture::open(Some("m1")).await;
    let id = f.request(&service(), filing()).await;
    for (reason, message) in [
        (
            json!("preview_unavailable"),
            "reason must be access_added or omitted",
        ),
        (
            json!("Access_added"),
            "reason must be access_added or omitted",
        ),
        (json!(""), "reason must be access_added or omitted"),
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
            assert_eq!(card["subject"]["label"], "Service Connections");
            for (served, filed) in [
                ("title", "title"),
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
