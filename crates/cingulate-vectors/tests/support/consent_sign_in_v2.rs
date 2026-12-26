//! Served samples for a card whose button opens a Google Workspace or Slack
//! sign-in again: filing and serving without `resource`, Slack with a label in
//! its id, the change in place, closing with `access_added` and the refusals.
//! And, in a set of their own, cards that name the Fonso that asks.

use std::{collections::BTreeMap, sync::Arc};

use async_trait::async_trait;
use cingulate_store::CHANGE_LOG_ROWS;
use ck_cingulate::{ResolvedAgent, Resolver, Stamp};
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

pub const CORPUS: &str = "consent-sign-in-v2";
pub const ASKED_BY_CORPUS: &str = "consent-sign-in-asked-by-v1";

const CEDAR: &str = "agent_5a3e000000000001";
const BIRCH: &str = "agent_5a3e000000000002";
/// No name is known for this one.
const NAMELESS: &str = "agent_5a3e000000000003";

struct Names;
#[async_trait]
impl Resolver for Names {
    async fn resolve(&self, agent: &str) -> Result<Option<ResolvedAgent>, String> {
        let name = match agent {
            CEDAR => "Cedar",
            BIRCH => "Birch",
            _ => return Ok(None),
        };
        Ok(Some(ResolvedAgent {
            name: Some(name.into()),
            retired: false,
        }))
    }
}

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
        "sample-orchestrator",
        ScopeKind::Head,
        ScopeAttributes::new().with_agent_id(Some("agent-sample".into())),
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

fn card_with_sign_in(
    sign_in: Value,
    title: &str,
    prompt: &str,
    missing: &str,
    target: &str,
) -> Value {
    let id = sign_in["id"].as_str().unwrap();
    json!({
        "kind": "consent",
        "title": title,
        "prompt": prompt,
        "facts": [
            {"label": "Missing", "value": missing},
            {"label": "Counts for", "value": "Every Fonso that may use this service"}
        ],
        "sign_in": sign_in,
        "options": [
            {"id": "not_now", "label": "Not now", "effect": "decline"},
            {
                "id": "dont_ask", "label": "Don't ask again", "effect": "decline",
                "detail": "Fonsos then see only the tools that this sign-in allows."
            }
        ],
        "default": "not_now",
        "urgency": "normal",
        "dedup_key": format!("sign-in:{id}"),
        "on_expiry": "deny",
        "material_damage": false,
        "scope": {"operation": "service.sign_in"},
        "late_execution": "notify_only",
        "target": {"kind": "service", "label": target}
    })
}

fn google_filing() -> Value {
    card_with_sign_in(
        json!({
            "label": "Add permission…",
            "provider": "google-workspace",
            "id": "oauth:google-workspace",
            "scopes": ["https://www.googleapis.com/auth/gmail.modify"]
        }),
        "Gmail needs more access",
        "Cedar wants to use “Send email”. The Google sign-in doesn't allow it yet.",
        "gmail.modify",
        "Gmail",
    )
}

fn slack_filing() -> Value {
    card_with_sign_in(
        json!({
            "label": "Add permission…",
            "provider": "slack",
            "id": "oauth:slack:acme",
            "scopes": ["chat:write"]
        }),
        "Slack needs more access",
        "Cedar wants to post a message. The Slack sign-in doesn't allow it yet.",
        "chat:write",
        "Slack",
    )
}

fn mcp_filing() -> Value {
    card_with_sign_in(
        json!({
            "label": "Add access…",
            "provider": "mcp",
            "id": "oauth:mcp:mcp.cloudflare.com-08594bff",
            "resource": "https://mcp.cloudflare.com/mcp",
            "scopes": ["account:read", "user:read", "workers:read", "workers:write"]
        }),
        "Cloudflare needs more access",
        "Cedar wants to use “Execute”. The sign-in at Cloudflare doesn't allow it yet.",
        "workers:write",
        "Cloudflare",
    )
}

fn changed_google_filing() -> Value {
    let mut body = google_filing();
    body["facts"][0]["value"] = json!("gmail.modify, gmail.labels");
    body["sign_in"]["scopes"]
        .as_array_mut()
        .unwrap()
        .push(json!("https://www.googleapis.com/auth/gmail.labels"));
    body
}

async fn fixture() -> Fixture {
    let fixture = Fixture::open_with_resolver(None, CHANGE_LOG_ROWS, Arc::new(Names)).await;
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

fn assert_button_without_resource(served: &Value, expected: &Value) {
    assert_eq!(served, expected);
    assert!(served.get("resource").is_none(), "{served}");
}

/// Filed and served on every app: `consent.list_pending`, `consent.get`,
/// `consent.watch_pending` and the filing module's own `consent.get`.
async fn filed_and_served(body: Value) -> Value {
    let f = fixture().await;
    let mut watch = watch(&f).await;
    let (filed, id) = file(&f, body.clone()).await;
    let watch_item = watch.next_value().await;
    assert_eq!(watch_item["type"], "changed");
    assert_button_without_resource(&watch_item["card"]["signIn"], &body["sign_in"]);
    let reads = app_reads(&f, &id).await;
    for route in ["local_desktop", "phone", "paired_desktop"] {
        assert_button_without_resource(&result(&reads[route]["get"])["signIn"], &body["sign_in"]);
    }
    assert_eq!(&watch_item["card"], result(&reads["phone"]["get"]));
    let own = read_back(&f, &id).await;
    assert_button_without_resource(&result(&own)["sign_in"], &body["sign_in"]);
    watch.unsubscribe();
    json!({"file": filed, "watch_item": watch_item, "apps": reads, "requester_get": own})
}

async fn change_in_place() -> Value {
    let f = fixture().await;
    let (filed, id) = file(&f, google_filing()).await;
    let before = app_get(&f, "phone", &phone(), &id).await;
    let mut watch = watch(&f).await;
    let announced = f.queued_notices();
    let changed_body = changed_google_filing();
    let (changed, same) = file(&f, changed_body.clone()).await;
    assert_eq!(same, id);
    let item = watch.next_value().await;
    assert_eq!(item["type"], "changed");
    assert_button_without_resource(&item["card"]["signIn"], &changed_body["sign_in"]);
    // Nobody is told a second time about a card that is already open.
    assert_eq!(f.queued_notices(), announced);
    let after = app_reads(&f, &id).await;
    assert_eq!(result(&after["phone"]["get"]), &item["card"]);
    let own = read_back(&f, &id).await;
    assert_button_without_resource(&result(&own)["sign_in"], &changed_body["sign_in"]);
    watch.unsubscribe();
    json!({
        "first_file": filed, "phone_get_before": before,
        "second_file": changed, "watch_item": item,
        "apps_after": after, "requester_get_after": own,
    })
}

async fn closed_access_added() -> Value {
    let f = fixture().await;
    let (filed, id) = file(&f, google_filing()).await;
    let mut watch = watch(&f).await;
    f.clock.set(ANSWERED);
    let withdraw = call(
        &f,
        "requester",
        &requester(),
        "consent.withdraw",
        json!({"elicitation_id": id, "reason": "access_added"}),
    )
    .await;
    let item = watch.next_value().await;
    let mut settled = Map::new();
    for (route, stamp) in apps() {
        let card = app_get(&f, route, &stamp, &id).await;
        assert_eq!(result(&card), &item["card"]);
        assert_button_without_resource(&result(&card)["signIn"], &google_filing()["sign_in"]);
        settled.insert(route.into(), card);
    }
    assert_eq!(item["card"]["state"], "withdrawn");
    assert_eq!(item["card"]["withdrawnReason"], "access_added");
    let own = read_back(&f, &id).await;
    assert_eq!(result(&own), result(&withdraw));
    assert_eq!(result(&own)["withdrawn_reason"], "access_added");
    watch.unsubscribe();
    json!({
        "file": filed, "withdraw": withdraw, "watch_item": item,
        "apps_get": settled, "requester_get": own,
    })
}

async fn refusals() -> Value {
    const REFUSED: &str = "elicitation_requester_refused";
    const INVALID: &str = "elicitation_invalid_request";
    let f = fixture().await;
    let mut cases = Map::new();

    for (name, route, stamp, body) in [
        (
            "other_requester",
            "direct",
            stamp("direct"),
            google_filing(),
        ),
        (
            "agent_scope",
            "requester_on_agent_scope",
            agent_route(),
            google_filing(),
        ),
        (
            "paired_computer_scope",
            "requester_on_paired_computer_scope",
            paired_computer_route(),
            slack_filing(),
        ),
    ] {
        let case = call(&f, route, &stamp, "consent.request", body).await;
        assert_eq!(case["reply"]["error"]["code"], REFUSED, "{name}: {case}");
        cases.insert(name.into(), case);
    }

    let with = |base: Value, pointer: &str, value: Value| {
        let mut body = base;
        let (parent, member) = pointer.rsplit_once('/').unwrap();
        body.pointer_mut(parent).unwrap()[member] = value;
        body
    };
    let without = |base: Value, member: &str| {
        let mut body = base;
        body["sign_in"].as_object_mut().unwrap().remove(member);
        body
    };
    let scopes = |count: usize| -> Value {
        json!((0..count)
            .map(|i| format!("scope{i:03}"))
            .collect::<Vec<_>>())
    };
    let too_long_id = format!("oauth:slack:{}", "a".repeat(200 - "oauth:slack:".len() + 1));

    let invalid_bodies = [
        // Provider and resource pairings.
        (
            "google_workspace_with_resource",
            with(
                google_filing(),
                "/sign_in/resource",
                json!("https://mail.google.com/mail"),
            ),
        ),
        (
            "slack_with_resource",
            with(
                slack_filing(),
                "/sign_in/resource",
                json!("https://slack.com/api"),
            ),
        ),
        (
            "google_workspace_resource_null",
            with(google_filing(), "/sign_in/resource", Value::Null),
        ),
        ("mcp_without_resource", without(mcp_filing(), "resource")),
        (
            "unknown_provider",
            with(mcp_filing(), "/sign_in/provider", json!("github")),
        ),
        // Ids belong to their provider.
        (
            "google_workspace_id_of_slack",
            with(google_filing(), "/sign_in/id", json!("oauth:slack")),
        ),
        (
            "slack_id_of_google_workspace",
            with(
                slack_filing(),
                "/sign_in/id",
                json!("oauth:google-workspace"),
            ),
        ),
        (
            "mcp_id_of_google_workspace",
            with(mcp_filing(), "/sign_in/id", json!("oauth:google-workspace")),
        ),
        (
            "google_workspace_id_suffix",
            with(
                google_filing(),
                "/sign_in/id",
                json!("oauth:google-workspacex"),
            ),
        ),
        (
            "google_workspace_id_empty_label",
            with(
                google_filing(),
                "/sign_in/id",
                json!("oauth:google-workspace:"),
            ),
        ),
        (
            "slack_id_suffix",
            with(slack_filing(), "/sign_in/id", json!("oauth:slackx")),
        ),
        (
            "slack_id_empty_label",
            with(slack_filing(), "/sign_in/id", json!("oauth:slack:")),
        ),
        (
            "google_workspace_id_with_space",
            with(
                google_filing(),
                "/sign_in/id",
                json!("oauth:google-workspace:two words"),
            ),
        ),
        (
            "slack_id_too_long",
            with(slack_filing(), "/sign_in/id", json!(too_long_id)),
        ),
        (
            "mcp_id_without_prefix",
            with(mcp_filing(), "/sign_in/id", json!("mcp.cloudflare.com")),
        ),
        // Scope counts and entries.
        (
            "google_workspace_65_scopes",
            with(google_filing(), "/sign_in/scopes", scopes(65)),
        ),
        (
            "slack_65_scopes",
            with(slack_filing(), "/sign_in/scopes", scopes(65)),
        ),
        (
            "google_workspace_no_scopes",
            with(google_filing(), "/sign_in/scopes", json!([])),
        ),
        (
            "mcp_513_scopes",
            with(mcp_filing(), "/sign_in/scopes", scopes(513)),
        ),
        (
            "slack_repeated_scope",
            with(
                slack_filing(),
                "/sign_in/scopes",
                json!(["chat:write", "chat:write"]),
            ),
        ),
        (
            "google_workspace_scope_with_space",
            with(google_filing(), "/sign_in/scopes", json!(["gmail modify"])),
        ),
        // Closed object, card kind, declines, excluded members and label.
        (
            "other_kind",
            with(google_filing(), "/kind", json!("package")),
        ),
        (
            "option_that_allows",
            with(google_filing(), "/options/1/effect", json!("grant")),
        ),
        (
            "with_card_picks",
            with(google_filing(), "/card_picks", json!({"sections": []})),
        ),
        (
            "with_picks_digest",
            with(google_filing(), "/picks_digest", json!("sample")),
        ),
        (
            "with_transient_preview",
            with(
                google_filing(),
                "/transient_preview",
                json!({"label": "Draft", "text": "Hi"}),
            ),
        ),
        (
            "with_preview_digest",
            with(google_filing(), "/preview_digest", json!("sample")),
        ),
        (
            "with_require_presence",
            with(google_filing(), "/require_presence", json!(true)),
        ),
        (
            "with_option_require_presence",
            with(google_filing(), "/options/1/require_presence", json!(true)),
        ),
        (
            "with_applies_to",
            with(google_filing(), "/applies_to", json!("every_computer")),
        ),
        (
            "unknown_member",
            with(google_filing(), "/sign_in/replace", json!(true)),
        ),
        ("missing_label", without(google_filing(), "label")),
        ("slack_missing_id", without(slack_filing(), "id")),
        (
            "label",
            with(google_filing(), "/sign_in/label", json!("…".repeat(65))),
        ),
    ];

    for (name, body) in invalid_bodies {
        let case = call(&f, "requester", &requester(), "consent.request", body).await;
        assert_eq!(case["reply"]["error"]["code"], INVALID, "{name}: {case}");
        cases.insert(name.into(), case);
    }

    let (filed, id) = file(&f, google_filing()).await;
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

fn asked_by(agent_id: &str) -> Value {
    let mut body = google_filing();
    body["asked_by"] = json!({"agent_id": agent_id});
    body
}

/// Every app reads who asks from `subject`, and only from there.
fn assert_asks(card: &Value, subject: Value) {
    assert_eq!(card["subject"], subject, "{card}");
    assert_eq!(card["requesterName"], "Service Connections");
    assert!(card.get("askedBy").is_none(), "{card}");
}

fn fonso(agent_id: &str, label: &str) -> Value {
    json!({"agentId": agent_id, "headAgentId": agent_id, "label": label})
}

async fn asked_by_a_fonso(agent_id: &str, label: &str) -> Value {
    let body = asked_by(agent_id);
    let case = filed_and_served(body.clone()).await;
    for (route, _) in apps() {
        let card = result(&case["apps"][route]["get"]);
        assert_asks(card, fonso(agent_id, label));
    }
    let own = result(&case["requester_get"]);
    assert_eq!(own["asked_by"], body["asked_by"]);
    case
}

/// The first Fonso has what it needed and the next one still waits; then nobody
/// in particular does. It stays the same card, and nobody is told again.
async fn passed_on() -> Value {
    let f = fixture().await;
    let (filed, id) = file(&f, asked_by(CEDAR)).await;
    let mut watch = watch(&f).await;
    let announced = f.queued_notices();

    let mut body = asked_by(BIRCH);
    body["prompt"] =
        json!("Birch wants to use “Send email”. The Google sign-in doesn't allow it yet.");
    let mut nobody = google_filing();
    nobody["prompt"] =
        json!("Two Fonsos want to use “Send email”. The Google sign-in doesn't allow it yet.");
    let mut steps = Vec::new();
    for (body, subject) in [
        (body, fonso(BIRCH, "Birch")),
        (nobody, json!({"label": "Service Connections"})),
    ] {
        let (refiled, same) = file(&f, body.clone()).await;
        assert_eq!(same, id);
        let item = watch.next_value().await;
        assert_eq!(item["type"], "changed");
        assert_asks(&item["card"], subject);
        assert_eq!(item["card"]["prompt"], body["prompt"]);
        let get = app_get(&f, "phone", &phone(), &id).await;
        assert_eq!(result(&get), &item["card"]);
        steps.push(json!({"file": refiled, "watch_item": item, "phone_get": get}));
    }
    assert_eq!(f.queued_notices(), announced);
    watch.unsubscribe();
    json!({"first_file": filed, "steps": steps})
}

async fn asked_by_refusals() -> Value {
    let f = fixture().await;
    let mut cases = Map::new();
    let with = |value: Value| {
        let mut body = google_filing();
        body["asked_by"] = value;
        body
    };
    let mut without_button = asked_by(CEDAR);
    without_button.as_object_mut().unwrap().remove("sign_in");
    for (name, body) in [
        ("null", with(Value::Null)),
        ("only_the_id", with(json!(CEDAR))),
        ("no_agent_id", with(json!({}))),
        ("agent_id_is_a_number", with(json!({"agent_id": 7}))),
        ("agent_id_empty", with(json!({"agent_id": ""}))),
        (
            "agent_id_with_space",
            with(json!({"agent_id": "agent one"})),
        ),
        (
            "agent_id_too_long",
            with(json!({"agent_id": "a".repeat(129)})),
        ),
        (
            "unknown_member",
            with(json!({"agent_id": CEDAR, "name": "Cedar"})),
        ),
        ("without_sign_in", without_button),
    ] {
        let case = call(&f, "requester", &requester(), "consent.request", body).await;
        let error = &case["reply"]["error"];
        assert_eq!(
            error["code"], "elicitation_invalid_request",
            "{name}: {case}"
        );
        cases.insert(name.into(), case);
    }
    Value::Object(cases)
}

pub async fn generate_asked_by() -> BTreeMap<String, Vec<u8>> {
    files([
        ("filed.json", asked_by_a_fonso(CEDAR, "Cedar").await),
        (
            "no-name.json",
            asked_by_a_fonso(NAMELESS, "Service Connections").await,
        ),
        ("passed-on.json", passed_on().await),
        ("refusals.json", asked_by_refusals().await),
    ])
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    files([
        ("filed.json", filed_and_served(google_filing()).await),
        (
            "slack-labelled.json",
            filed_and_served(slack_filing()).await,
        ),
        ("change-in-place.json", change_in_place().await),
        ("closed-access-added.json", closed_access_added().await),
        ("refusals.json", refusals().await),
    ])
}

fn files<const N: usize>(values: [(&str, Value); N]) -> BTreeMap<String, Vec<u8>> {
    values
        .into_iter()
        .map(|(name, value)| {
            let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
            bytes.push(b'\n');
            (name.into(), bytes)
        })
        .collect()
}
