use std::{future::pending, path::Path, sync::Arc};

use async_trait::async_trait;
use cingulate_store::ConsentStore;
use ck_cingulate::{
    Handler, Options, PermissionsCallError, PermissionsCatalog, PermissionsRuntime, Stamp,
    WatchSink,
};
use cortexkit_causes::Causes;
use rusqlite::Connection;
use serde_json::{json, Value};
use subc_client_rs::{config::ConfigError, HandlerOutcome, ModuleHandler};
use subc_protocol::ModuleHelloAckBody;

use crate::{
    permissions_sign,
    served_permissions::{self, confirmed_phone_revoke, Answer, DurableFixture, Provider, Runtime},
    support::{self, descriptor, operator, owner, Fixture, TestClock, NOW},
};

pub const CORPUS: &str = "causes-cingulate-v1";

pub async fn call(handler: &Handler, stamp: &Stamp, method: &str, params: Value) -> HandlerOutcome {
    let body = json!({"method":method, "params":params});
    handler
        .handle_stamped(stamp, body.to_string().as_bytes())
        .await
}

async fn start(path: &Path) -> Handler {
    let handler = Handler::new(Options {
        data_home: path.parent().unwrap().to_str().unwrap().into(),
        clock: Arc::new(TestClock::new(NOW)),
        sweep_timer: false,
        ..Options::default()
    });
    handler
        .hello_ack(&ModuleHelloAckBody {
            negotiated_ver: 1,
            subc_ops: vec![],
            subc_capabilities: vec![],
            storage: Some(serde_json::to_value(descriptor(path)).unwrap()),
            machine_id: None,
            resume_token: None,
        })
        .await;
    handler
}

struct NoItems;

#[async_trait]
impl WatchSink for NoItems {
    async fn emit(&self, _: Vec<u8>) -> Result<(), String> {
        panic!("a refusal before the first item must not send an item")
    }

    async fn ended(&self) {
        pending().await
    }
}

async fn closed_stores() -> [(&'static str, HandlerOutcome); 5] {
    let dir = tempfile::tempdir().unwrap();
    // Each store needs its own directory because the lease also lives there.
    let path = |name| {
        let parent = dir.path().join(name);
        std::fs::create_dir(&parent).unwrap();
        parent.join("cards.sqlite")
    };
    let damaged = path("damaged");
    std::fs::write(&damaged, b"not a database").unwrap();
    let newer = path("newer");
    drop(ConsentStore::open(&descriptor(&newer), NOW).unwrap());
    Connection::open(&newer)
        .unwrap()
        .execute_batch(
            "UPDATE cortexkit_schema_version SET version=version+1
         WHERE version=(SELECT max(version) FROM cortexkit_schema_version);
         UPDATE store_floor SET step=(SELECT max(version) FROM cortexkit_schema_version);",
        )
        .unwrap();
    let foreign = path("foreign");
    let mut other_owner = descriptor(&foreign);
    other_owner.module_id = "other-module".into();
    drop(cortexkit_store::open_sqlite(&other_owner).unwrap());
    let unavailable = path("unavailable");
    std::fs::create_dir(&unavailable).unwrap();
    let busy = path("busy");
    let _held = ConsentStore::open(&descriptor(&busy), NOW).unwrap();

    async fn file_card(path: &Path) -> HandlerOutcome {
        call(
            &start(path).await,
            &owner(),
            "consent.request",
            support::request_body(),
        )
        .await
    }
    let busy = start(&busy)
        .await
        .handle_watch_stamped(
            &operator(),
            br#"{"method":"consent.watch_pending","params":{}}"#,
            &NoItems,
        )
        .await;

    [
        ("database_damaged", file_card(&damaged).await),
        ("database_foreign", file_card(&foreign).await),
        ("database_in_use", busy),
        ("database_newer", file_card(&newer).await),
        ("database_unavailable", file_card(&unavailable).await),
    ]
}

async fn disk_full() -> HandlerOutcome {
    let fixture = Fixture::open(None).await;
    // The trigger makes filing a card need more pages even if the file had
    // some free space inside it. SQLite itself returns the full-disk error.
    fixture
        .sql()
        .execute_batch(
            "CREATE TABLE filler (body BLOB);
         CREATE TRIGGER fill_disk BEFORE INSERT ON elicitation_records
         BEGIN INSERT INTO filler VALUES (zeroblob(1048576)); END;",
        )
        .unwrap();
    fixture.handler.limit_database_pages().await.unwrap();
    call(
        &fixture.handler,
        &owner(),
        "consent.request",
        support::request_body(),
    )
    .await
}

struct SilentCatalog;

#[async_trait]
impl PermissionsRuntime for SilentCatalog {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        pending().await
    }

    async fn call(&self, _: &str, _: &str, _: Value) -> Result<Value, PermissionsCallError> {
        panic!("cannot call a provider without reading the catalog")
    }
}

/// The codes in their order. Each stands in the list of its owner, and what a failed
/// database means for the person comes before the reason.
pub fn codes(detail: &Value) -> Vec<String> {
    let causes = Causes::from_detail(detail).unwrap_or_else(|| panic!("no causes in {detail}"));
    let [ours, stores] =
        [ck_cingulate::causes::LIST, cortexkit_store::causes::LIST].map(|list| list.to_list());
    for cause in causes.iter() {
        let list = match cause.module.as_deref() {
            None => &ours,
            Some(owner) => {
                assert_eq!(owner, stores.owner);
                &stores
            }
        };
        list.allows(cause)
            .unwrap_or_else(|error| panic!("{detail}: {error}"));
    }
    let of_store = causes.iter().filter(|cause| cause.module.is_some()).count();
    assert_eq!(causes.len(), 1 + of_store, "{detail}");
    if of_store == 1 {
        assert_eq!(causes[0].code, "approvals_unavailable");
    }
    causes.iter().map(|cause| cause.code.clone()).collect()
}

/// `health.check` with one reason after the other.
async fn health() -> Value {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cards.sqlite");
    std::fs::write(&path, b"not a database").unwrap();
    let damaged = start(&path).await;
    let settings_only = Fixture::open(None).await;
    let mut recorded = Vec::new();
    for (case, handler) in [
        ("healthy", &settings_only.handler),
        ("database", &damaged),
        ("settings", &settings_only.handler),
        ("database_and_settings", &damaged),
    ] {
        if case.contains("settings") {
            handler.on_config_error(ConfigError::Timeout).await;
        }
        recorded.push(json!({"case":case,"reply":handler.health_answer().await}));
    }
    json!(recorded)
}

const MODULE: &str = "example-module";

/// What a module says when it can't open its database: its own cause without its name,
/// as modules send it, then the one of the shared library.
fn module_reasons() -> Value {
    json!([
        {"code":"permissions_unreadable","group":"disk"},
        {"code":"database_unavailable","group":"disk","module":"cortexkit-store",
            "values":{"module":{"id":MODULE}}},
    ])
}

/// A module's own reasons beside its status on the page.
async fn unread_list() -> Value {
    let mut refusing = Provider::new(MODULE, json!([]));
    refusing.list = Answer::Because("store_error", module_reasons());
    let readable = Provider::new("other-module", json!([]));
    let handler = served_permissions::handler(Arc::new(Runtime::new(vec![refusing, readable])));
    let direct = Stamp::from_principal(Some(&subc_protocol::Principal::Direct));
    let request = json!({"method":"permissions.list_all","params":{}});
    let outcome = call(&handler, &direct, "permissions.list_all", json!({})).await;
    let HandlerOutcome::Response(reply) = outcome else {
        panic!("a refused list doesn't fail the page: {outcome:?}");
    };
    let reply: Value = serde_json::from_slice(&reply).unwrap();
    json!({
        "request": request,
        "module_answers": {"code":"store_error","detail":{"causes":module_reasons()}},
        "reply": reply,
    })
}

/// The answers of `permissions.revoke` that carry a module's own reasons.
async fn removals() -> Value {
    let mail = json!([{"code":"mail_waits_for_save","group":"wait"}]);
    let refusal = json!({"code":"store_error","detail":{"causes":module_reasons()}});
    let refuses = || Answer::Because("store_error", module_reasons());
    let cases = [
        ("refused", false, refusal.clone(), refuses()),
        ("refused_and_stored", true, refusal, refuses()),
        {
            let reply = json!({"outcome":"save_unconfirmed",
                "message":"An email is already with Apple Mail.","causes":mail});
            (
                "save_unconfirmed",
                true,
                reply.clone(),
                Answer::Reply(reply),
            )
        },
        {
            let reply = json!({"outcome":"revoked",
                "causes":[{"code":"other_changes_off","group":"permission"}]});
            ("revoked", false, reply.clone(), Answer::Reply(reply))
        },
    ];
    let mut recorded = Vec::new();
    for (case, durable, module_answer, answer) in cases {
        let row = served_permissions::row(MODULE, "grt-1", "agent-cedar");
        let mut provider = Provider::new(MODULE, json!([row]));
        provider.revoke = answer;
        if durable {
            provider = provider.durable();
        }
        let fixture = DurableFixture::open(Arc::new(Runtime::new(vec![provider])), false).await;
        let params = json!({"module":MODULE,"id":"grt-1"});
        let reply = confirmed_phone_revoke(&fixture.handler, params.clone())
            .await
            .unwrap();
        recorded.push(json!({
            "case": case,
            "stored_for_the_module": durable,
            "request": {"method":"permissions.revoke","params":params},
            "module_answers": module_answer,
            "reply": {"result":reply},
        }));
    }
    json!(recorded)
}

pub async fn generate() -> Vec<(String, Vec<u8>)> {
    let list = ck_cingulate::causes::LIST.to_list();
    list.check().unwrap();

    let fixture = Fixture::open(None).await;
    fixture
        .handler
        .set_permissions_runtime(Arc::new(SilentCatalog));
    let phone = Stamp::from_bind(&support::answer_routes::phone_bind());
    let app_too_old = call(
        &fixture.handler,
        &phone,
        "consent.preview_open",
        json!({"elicitationId":"el-1"}),
    )
    .await;
    let not_verified = call(
        &fixture.handler,
        &phone,
        "consent.history_delete",
        json!({}),
    )
    .await;
    tokio::time::pause();
    let modules_unknown = call(&fixture.handler, &phone, "permissions.list_all", json!({})).await;
    tokio::time::resume();

    let [single, batch] = permissions_sign::prepare_size_refusals().await;
    let cases = closed_stores().await.into_iter().chain([
        ("app_too_old", app_too_old),
        ("disk_full", disk_full().await),
        ("modules_unknown", modules_unknown),
        ("not_verified", not_verified),
        ("permission_too_large", single),
        ("too_many_permissions", batch),
    ]);
    let mut files = vec![(list.file_name(), list.to_json().into_bytes())];
    for (name, outcome) in cases {
        let HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
        } = outcome
        else {
            panic!("{name}: expected an error with a cause, got {outcome:?}");
        };
        assert_eq!(codes(&detail).last().unwrap(), name, "{detail}");
        let reply = json!({"code":code,"message":message,"detail":detail});
        let bytes = format!("{}\n", serde_json::to_string_pretty(&reply).unwrap()).into_bytes();
        files.push((format!("{name}.json"), bytes));
    }
    for (name, recorded) in [
        ("health.json", health().await),
        ("module-list-unread.json", unread_list().await),
        ("module-removals.json", removals().await),
    ] {
        let bytes = format!("{}\n", serde_json::to_string_pretty(&recorded).unwrap());
        files.push((name.into(), bytes.into_bytes()));
    }
    files
}
