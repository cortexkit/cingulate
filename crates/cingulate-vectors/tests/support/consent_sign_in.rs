//! Served samples for a card with a button that opens a service's sign-in
//! again: filing, the change in place, closing with a reason, both answers and
//! the refusals.

use std::collections::BTreeMap;

use ck_cingulate::Stamp;
use serde_json::{json, Map, Value};
use subc_client_rs::{RouteBindRequest, RouteHandle};
use subc_protocol::{
    scope::{
        FederatedAttributes, FederatedPeerClass, ParentState, ScopeAttributes, ScopeKind,
        ScopeStamp,
    },
    BindIdentity, RouteTarget,
};

use crate::{
    support::{answer_routes, app_body, stamp, worker::principal, Fixture, ANSWERED},
    watch_pending::{Watch, INSTANCE},
};

pub const CORPUS: &str = "consent-sign-in-v1";

/// The module that runs the services, on its own route without any agent.
fn requester() -> Stamp {
    stamp("reserved:plexus")
}

/// The same module, called on a session's scope.
fn scoped(owner: &str, kind: ScopeKind, attributes: ScopeAttributes) -> Stamp {
    Stamp::from_bind(
        &RouteBindRequest::new(
            RouteHandle::detached(23, 1),
            RouteTarget::ManagementSurface {
                module_id: "cingulate".into(),
            },
            BindIdentity::new("sample-provider", "sample-session"),
        )
        .with_principal(principal("plexus"))
        .with_scope(
            ScopeStamp::new(principal(owner), "sample-scope", 1, kind)
                .with_attributes(attributes)
                .with_owner_authorized(true)
                .with_parent_state(Some(ParentState::Linked)),
        ),
    )
}

fn agent_route() -> Stamp {
    scoped(
        "prefrontal",
        ScopeKind::Head,
        ScopeAttributes::new().with_agent_id(Some("agent-alf".into())),
    )
}

fn paired_computer_route() -> Stamp {
    scoped(
        "callosum",
        ScopeKind::Federated,
        ScopeAttributes::new().with_federated(Some(FederatedAttributes::new(
            FederatedPeerClass::Computer,
            "2".repeat(32),
            "sample-pair".into(),
            "Example computer".into(),
        ))),
    )
}

fn apps() -> [(&'static str, Stamp); 3] {
    [
        (
            "local_desktop",
            Stamp::from_bind(&answer_routes::local_bind()),
        ),
        ("phone", Stamp::from_bind(&answer_routes::phone_bind())),
        (
            "paired_desktop",
            Stamp::from_bind(&answer_routes::paired_bind()),
        ),
    ]
}

fn phone() -> Stamp {
    Stamp::from_bind(&answer_routes::phone_bind())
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
        "sign_in": {
            "label": "Add access…",
            "provider": "mcp",
            "id": "oauth:mcp:mcp.cloudflare.com-08594bff",
            "resource": "https://mcp.cloudflare.com/mcp",
            "scopes": ["account:read", "user:read", "workers:read", "workers:write"]
        },
        "options": [
            {"id": "not_now", "label": "Not now", "effect": "decline"},
            {
                "id": "dont_ask", "label": "Don't ask again", "effect": "decline",
                "detail": "Fonsos then see only the tools that this sign-in allows."
            }
        ],
        "default": "not_now",
        "urgency": "normal",
        "dedup_key": "sign-in:oauth:mcp:mcp.cloudflare.com-08594bff",
        "on_expiry": "deny",
        "material_damage": false,
        "scope": {"operation": "service.sign_in"},
        "late_execution": "notify_only",
        "target": {"kind": "service", "label": "Cloudflare"}
    })
}

/// The service asked for one permission more while the card was open.
fn changed_filing() -> Value {
    let mut body = filing();
    body["facts"][0]["value"] = json!("workers:write, d1:write");
    body["sign_in"]["scopes"]
        .as_array_mut()
        .unwrap()
        .push(json!("d1:write"));
    body
}

async fn fixture() -> Fixture {
    let fixture = Fixture::open(None).await;
    fixture.pin_store_instance(INSTANCE);
    fixture
}

async fn call(f: &Fixture, route: &str, stamp: &Stamp, method: &str, params: Value) -> Value {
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

async fn file(f: &Fixture, body: Value) -> (Value, String) {
    let filed = call(f, "requester", &requester(), "consent.request", body).await;
    let id = result(&filed)["elicitation_id"].as_str().unwrap().into();
    (filed, id)
}

async fn read_back(f: &Fixture, id: &str) -> Value {
    call(
        f,
        "requester",
        &requester(),
        "consent.get",
        json!({"elicitation_id": id}),
    )
    .await
}

async fn app_get(f: &Fixture, route: &str, stamp: &Stamp, id: &str) -> Value {
    call(f, route, stamp, "consent.get", json!({"elicitationId": id})).await
}

/// The card as every app reads it, by itself and in the list.
async fn app_reads(f: &Fixture, id: &str) -> Value {
    let mut reads = Map::new();
    for (route, stamp) in apps() {
        let get = app_get(f, route, &stamp, id).await;
        let list = call(f, route, &stamp, "consent.list_pending", json!({})).await;
        assert_eq!(result(&list)["records"], json!([result(&get)]));
        reads.insert(route.into(), json!({"get": get, "list": list}));
    }
    Value::Object(reads)
}

async fn watch(f: &Fixture) -> Watch {
    let mut watch = Watch::open(&f.handler, &phone(), json!({}));
    assert_eq!(watch.next_value().await, json!({"type": "reread"}));
    watch
}

async fn filed_card() -> Value {
    let f = fixture().await;
    let (filed, id) = file(&f, filing()).await;
    let reads = app_reads(&f, &id).await;
    for route in ["local_desktop", "phone", "paired_desktop"] {
        assert_eq!(
            result(&reads[route]["get"])["signIn"],
            filing()["sign_in"],
            "{route}"
        );
    }
    let own = read_back(&f, &id).await;
    assert_eq!(result(&own)["sign_in"], filing()["sign_in"]);
    json!({"file": filed, "apps": reads, "requester_get": own})
}

async fn change_in_place() -> Value {
    let f = fixture().await;
    let (filed, id) = file(&f, filing()).await;
    let before = app_get(&f, "phone", &phone(), &id).await;
    let mut watch = watch(&f).await;
    let announced = f.queued_notices();
    let (changed, same) = file(&f, changed_filing()).await;
    assert_eq!(same, id);
    let item = watch.next_value().await;
    assert_eq!(item["type"], "changed");
    assert_eq!(item["card"]["signIn"], changed_filing()["sign_in"]);
    // Nobody is told a second time about a card that is already open.
    assert_eq!(f.queued_notices(), announced);
    let after = app_reads(&f, &id).await;
    assert_eq!(result(&after["phone"]["get"]), &item["card"]);
    let own = read_back(&f, &id).await;
    json!({
        "first_file": filed, "phone_get_before": before,
        "second_file": changed, "watch_item": item,
        "apps_after": after, "requester_get_after": own,
    })
}

async fn closed(reason: Option<&str>) -> Value {
    let f = fixture().await;
    let (filed, id) = file(&f, filing()).await;
    let mut watch = watch(&f).await;
    f.clock.set(ANSWERED);
    let mut params = json!({"elicitation_id": id});
    if let Some(reason) = reason {
        params["reason"] = json!(reason);
    }
    let withdraw = call(&f, "requester", &requester(), "consent.withdraw", params).await;
    let item = watch.next_value().await;
    let mut settled = Map::new();
    for (route, stamp) in apps() {
        let card = app_get(&f, route, &stamp, &id).await;
        assert_eq!(result(&card), &item["card"]);
        settled.insert(route.into(), card);
    }
    assert_eq!(item["card"]["state"], "withdrawn");
    assert_eq!(
        item["card"].get("withdrawnReason").and_then(Value::as_str),
        reason
    );
    let own = read_back(&f, &id).await;
    assert_eq!(result(&own), result(&withdraw));
    assert_eq!(
        result(&own).get("withdrawn_reason").and_then(Value::as_str),
        reason
    );
    json!({
        "file": filed, "withdraw": withdraw, "watch_item": item,
        "apps_get": settled, "requester_get": own,
    })
}

async fn answered(choice: &str) -> Value {
    let f = fixture().await;
    let (filed, id) = file(&f, filing()).await;
    f.clock.set(ANSWERED);
    f.uptime_ms
        .store(86_400_000, std::sync::atomic::Ordering::SeqCst);
    let answer = call(
        &f,
        "phone",
        &phone(),
        "consent.answer",
        json!({"elicitationId": id, "choiceId": choice}),
    )
    .await;
    assert_eq!(result(&answer)["ok"], true, "{answer}");
    let own = read_back(&f, &id).await;
    assert_eq!(result(&own)["answered_choice_id"], choice);
    json!({"file": filed, "answer": answer, "requester_get": own})
}

async fn refusals() -> Value {
    const REFUSED: &str = "elicitation_requester_refused";
    const INVALID: &str = "elicitation_invalid_request";
    let f = fixture().await;
    let mut cases = Map::new();

    for (name, route, stamp) in [
        ("other_requester", "direct", stamp("direct")),
        ("agent_scope", "requester_on_agent_scope", agent_route()),
        (
            "paired_computer_scope",
            "requester_on_paired_computer_scope",
            paired_computer_route(),
        ),
    ] {
        let case = call(&f, route, &stamp, "consent.request", filing()).await;
        assert_eq!(case["reply"]["error"]["code"], REFUSED, "{name}: {case}");
        cases.insert(name.into(), case);
    }

    let with = |pointer: &str, value: Value| {
        let mut body = filing();
        let (parent, member) = pointer.rsplit_once('/').unwrap();
        body.pointer_mut(parent).unwrap()[member] = value;
        body
    };
    let mut missing_member = filing();
    missing_member["sign_in"]
        .as_object_mut()
        .unwrap()
        .remove("resource");
    for (name, body) in [
        ("other_kind", with("/kind", json!("package"))),
        (
            "option_that_allows",
            with("/options/1/effect", json!("grant")),
        ),
        (
            "with_card_picks",
            with("/card_picks", json!({"sections": []})),
        ),
        ("with_picks_digest", with("/picks_digest", json!("sample"))),
        (
            "with_transient_preview",
            with(
                "/transient_preview",
                json!({"label": "Draft", "text": "Hi"}),
            ),
        ),
        (
            "with_preview_digest",
            with("/preview_digest", json!("sample")),
        ),
        (
            "with_require_presence",
            with("/require_presence", json!(true)),
        ),
        (
            "with_option_require_presence",
            with("/options/1/require_presence", json!(true)),
        ),
        (
            "with_applies_to",
            with("/applies_to", json!("every_computer")),
        ),
        ("unknown_member", with("/sign_in/replace", json!(true))),
        ("missing_member", missing_member),
        ("label", with("/sign_in/label", json!("…".repeat(65)))),
        ("provider", with("/sign_in/provider", json!("google"))),
        ("id", with("/sign_in/id", json!("oauth:google:mail"))),
        (
            "resource",
            with("/sign_in/resource", json!("http://mcp.cloudflare.com/mcp")),
        ),
        ("no_scopes", with("/sign_in/scopes", json!([]))),
        (
            "scope_with_space",
            with("/sign_in/scopes", json!(["account:read user:read"])),
        ),
        (
            "repeated_scope",
            with("/sign_in/scopes", json!(["user:read", "user:read"])),
        ),
        (
            "scopes_too_long_together",
            with(
                "/sign_in/scopes",
                json!((0..65).map(|i| format!("{i:0>256}")).collect::<Vec<_>>()),
            ),
        ),
    ] {
        let case = call(&f, "requester", &requester(), "consent.request", body).await;
        assert_eq!(case["reply"]["error"]["code"], INVALID, "{name}: {case}");
        cases.insert(name.into(), case);
    }

    let (filed, id) = file(&f, filing()).await;
    let withdraw = call(
        &f,
        "requester",
        &requester(),
        "consent.withdraw",
        json!({"elicitation_id": id, "reason": "preview_unavailable"}),
    )
    .await;
    assert_eq!(withdraw["reply"]["error"]["code"], INVALID);
    cases.insert(
        "withdraw_with_another_reason".into(),
        json!({"file": filed, "withdraw": withdraw}),
    );

    let ordinary = stamp("direct");
    let filed = call(&f, "direct", &ordinary, "consent.request", app_body()).await;
    let id = result(&filed)["elicitation_id"].clone();
    let withdraw = call(
        &f,
        "direct",
        &ordinary,
        "consent.withdraw",
        json!({"elicitation_id": id, "reason": "access_added"}),
    )
    .await;
    assert_eq!(withdraw["reply"]["error"]["code"], INVALID);
    cases.insert(
        "withdraw_reason_without_sign_in".into(),
        json!({"file": filed, "withdraw": withdraw}),
    );
    Value::Object(cases)
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    [
        ("filed.json", filed_card().await),
        ("change-in-place.json", change_in_place().await),
        (
            "closed-access-added.json",
            closed(Some("access_added")).await,
        ),
        ("closed-without-reason.json", closed(None).await),
        ("answered-not-now.json", answered("not_now").await),
        ("answered-dont-ask.json", answered("dont_ask").await),
        ("refusals.json", refusals().await),
    ]
    .into_iter()
    .map(|(name, value)| {
        let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
        bytes.push(b'\n');
        (name.into(), bytes)
    })
    .collect()
}
