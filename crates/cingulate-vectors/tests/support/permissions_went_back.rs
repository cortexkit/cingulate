//! Samples for the Permissions page after the CortexKit data folder went back.
//!
//! The real Approvals handler opens a scratch store on a manual clock. Restores
//! put back a SQLite snapshot taken earlier (made with `VACUUM INTO`, like a
//! live backup) while the mark file outside the data folder keeps its count.
#![allow(dead_code)]

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicI64, Ordering},
        Arc,
    },
};

use async_trait::async_trait;
use cingulate_store::StorageDescriptor;
use ck_cingulate::{Clock, Handler, Options, Stamp};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::RouteBindRequest;
use subc_protocol::{
    peer::OperatorApp, peer::RouteBindPeer, session::HealthStatus, ModuleHelloAckBody, Principal,
};

use super::served_permissions::{self as permissions, call, catalog_module, Provider, Runtime};

pub const CORPUS: &str = "permissions-went-back-v1";
pub const LIST: &str = "permissions.list_all";
pub const SEEN: &str = "permissions.went_back_seen";
pub const FEATURE: &str = "permissions-went-back";

/// Sunday 21:00, Unix ms: the day and time the restored snapshot carries.
pub const SUNDAY: i64 = 1_797_796_800_000;
const DAY_MS: i64 = 86_400_000;
const HOUR_MS: i64 = 3_600_000;
const TEN_MIN_MS: i64 = 600_000;

struct SceneClock(AtomicI64);

#[async_trait]
impl Clock for SceneClock {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }

    async fn sleep_until(&self, _: i64) {
        panic!("the sample scene drives ticks by hand");
    }
}

pub fn corpus() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors")
        .join(CORPUS)
}

fn provider_row(
    module: &str,
    id: &str,
    agent: &str,
    scope: &str,
    subject: &str,
    scope_label: &str,
    granted_at: i64,
) -> Value {
    let mut row = permissions::row(module, id, agent);
    row["scope"] = json!(scope);
    row["subject_label"] = json!(subject);
    row["scope_label"] = json!(scope_label);
    row["granted_at_ms"] = json!(granted_at);
    row
}

fn runtime() -> Arc<Runtime> {
    // One row granted before SUNDAY and one granted after it: after the restore
    // both count again, and the page's button opens this list.
    let mut cerebellum = Provider::new(
        "cerebellum",
        json!([
            provider_row(
                "cerebellum",
                "mail-given-later",
                "agent-alf",
                "app",
                "Mail",
                "the app Mail",
                SUNDAY + 2 * DAY_MS
            ),
            provider_row(
                "cerebellum",
                "textedit-earlier",
                "agent-alf",
                "app",
                "TextEdit",
                "the app TextEdit",
                SUNDAY - DAY_MS
            ),
        ]),
    );
    cerebellum.display_name = Some("Browser and Computer Use".into());
    let mut plexus = Provider::new(
        "plexus",
        json!([provider_row(
            "plexus",
            "send-mail",
            "agent-dune",
            "target_rule",
            "Send email",
            "sending email to anyone",
            SUNDAY - 2 * DAY_MS
        )]),
    );
    plexus.display_name = Some("Service Connections".into());
    plexus.display_name = Some("Service Connections".into());

    let mut runtime = Runtime::new(vec![
        cerebellum,
        plexus,
        catalog_module("ckbus", Some("Message Bus")),
    ]);
    runtime.catalog_complete = Some(true);
    Arc::new(runtime)
}

fn descriptor(db_path: &Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: "cingulate".into(),
        storage_namespace: "main".into(),
        isolation: cingulate_store::Isolation::Module,
        backend: cingulate_store::StorageBackend::Sqlite {
            path: db_path.to_str().unwrap().into(),
        },
    }
}

struct Scene {
    dir: tempfile::TempDir,
    state_dir: PathBuf,
    db_path: PathBuf,
    clock: Arc<SceneClock>,
    runtime: Arc<Runtime>,
    handler: Option<Handler>,
}

impl Scene {
    async fn start_fresh() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let data_home = dir.path().join("data");
        let state_dir = dir.path().join("state").join("cortexkit").join("cingulate");
        fs::create_dir_all(&data_home).unwrap();
        let db_path = data_home
            .join("cortexkit")
            .join("ck-cingulate")
            .join("store.db");
        fs::create_dir_all(db_path.parent().unwrap()).unwrap();
        let mut scene = Self {
            dir,
            state_dir,
            db_path,
            clock: Arc::new(SceneClock(AtomicI64::new(SUNDAY))),
            runtime: runtime(),
            handler: None,
        };
        scene.restart(SUNDAY).await;
        scene
    }

    fn handler(&self) -> &Handler {
        self.handler.as_ref().expect("scene store open")
    }

    async fn restart(&mut self, at_ms: i64) {
        self.handler = None;
        self.clock.0.store(at_ms, Ordering::Relaxed);
        let handler = Handler::new(Options {
            clock: self.clock.clone(),
            number_floor: Some(Arc::new(|| 0)),
            sweep_timer: false,
            data_home: self.db_path.parent().unwrap().to_str().unwrap().to_owned(),
            went_back_dir: Some(self.state_dir.clone()),
            ..Options::default()
        });
        handler.set_permissions_runtime(self.runtime.clone());
        handler
            .hello_ack(&ModuleHelloAckBody {
                negotiated_ver: 1,
                subc_ops: vec![],
                subc_capabilities: vec![],
                storage: Some(serde_json::to_value(descriptor(&self.db_path)).unwrap()),
                machine_id: None,
                resume_token: None,
            })
            .await;
        assert_eq!(handler.health_report().status, HealthStatus::Ok);
        self.handler = Some(handler);
    }

    /// Advance the clock and let one periodic sweep write the next mark.
    async fn tick_at(&mut self, at_ms: i64) {
        self.clock.0.store(at_ms, Ordering::Relaxed);
        self.handler().timer_tick().await.unwrap();
    }

    /// Snapshot `store.db` the way a live file backup would capture it.
    fn snapshot(&self, name: &str) -> PathBuf {
        let dest = self.dir.path().join(name);
        let _ = fs::remove_file(&dest);
        let conn = rusqlite::Connection::open(&self.db_path).unwrap();
        conn.execute_batch(&format!(
            "VACUUM INTO '{}'",
            dest.to_str().unwrap().replace('\'', "''")
        ))
        .unwrap();
        dest
    }

    /// Put an earlier database snapshot back into the data folder and start again,
    /// leaving the mark file outside the data folder where it is.
    async fn restore(&mut self, snapshot: &Path, at_ms: i64) {
        self.handler = None;
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = self.db_path.as_os_str().to_os_string();
            sidecar.push(suffix);
            let _ = fs::remove_file(PathBuf::from(sidecar));
        }
        fs::copy(snapshot, &self.db_path).unwrap();
        self.restart(at_ms).await;
    }

    fn file_mark_number(&self) -> i64 {
        let raw = fs::read_to_string(self.state_dir.join("went-back.json")).unwrap();
        serde_json::from_str::<Value>(&raw).unwrap()["number"]
            .as_i64()
            .unwrap()
    }
}

fn route_bind(name: &str) -> RouteBindRequest {
    match name {
        "phone" => permissions::bind(
            Principal::Reserved {
                module_id: "callosum".into(),
            },
            "fed-phone:0123456789abcdef0123456789abcdef",
        ),
        "local-desktop" => permissions::bind(Principal::Direct, "local-desktop").with_peer(
            RouteBindPeer::new().with_operator_app(Some(OperatorApp::new("alfonso-desktop", 5))),
        ),
        _ => unreachable!(),
    }
}

fn route_json(bind: &RouteBindRequest) -> Value {
    let stamp = Stamp::from_bind(bind);
    json!({
        "principal": stamp.principal,
        "harness": stamp.harness,
        "operator_surface": stamp.operator_surface,
        "operator_app": stamp.operator_app,
        "production_peer_build": stamp.production_peer_build,
    })
}

async fn frame(handler: &Handler, bind: &RouteBindRequest, method: &str, params: Value) -> Value {
    let stamp = Stamp::from_bind(bind);
    let result = call(handler, &stamp, method, params.clone()).await;
    let mut value = json!({
        "route": route_json(bind),
        "method": method,
        "request": params,
    });
    match result {
        Ok(reply) => value["reply"] = reply,
        Err(error) => value["error"] = error,
    }
    value
}

fn with_feature(mut extra: Value) -> Value {
    extra["clientFeatures"] = json!([FEATURE]);
    extra
}

/// A scene after the data folder went back to a Sunday snapshot while the mark
/// file outside had reached mark 6 (five marks ahead).
async fn restored_once() -> (Scene, i64) {
    let mut scene = Scene::start_fresh().await;
    assert_eq!(scene.file_mark_number(), 1);
    let sunday_snapshot = scene.snapshot("sunday-store.db");

    for step in 1..=5 {
        scene.tick_at(SUNDAY + step as i64 * 12 * HOUR_MS).await;
    }
    assert_eq!(scene.file_mark_number(), 6);

    let noticed_at = SUNDAY + 3 * DAY_MS + HOUR_MS;
    scene.restore(&sunday_snapshot, noticed_at).await;
    (scene, noticed_at)
}

pub async fn generate() -> BTreeMap<&'static str, Vec<u8>> {
    let phone = route_bind("phone");
    let desktop = route_bind("local-desktop");

    let (scene, noticed_at) = restored_once().await;
    let list_phone = frame(scene.handler(), &phone, LIST, with_feature(json!({}))).await;
    let list_desktop = frame(scene.handler(), &desktop, LIST, with_feature(json!({}))).await;
    let without_phone = frame(scene.handler(), &phone, LIST, json!({})).await;
    assert_eq!(
        list_phone["reply"]["went_back"],
        json!({"to_ms": SUNDAY, "noticed_at_ms": noticed_at})
    );
    assert_eq!(
        list_desktop["reply"]["went_back"],
        list_phone["reply"]["went_back"]
    );
    assert!(without_phone["reply"].get("went_back").is_none());
    assert_ne!(
        list_phone["reply"]["version"],
        without_phone["reply"]["version"]
    );

    let version = list_phone["reply"]["version"].clone();
    let unchanged = frame(
        scene.handler(),
        &phone,
        LIST,
        json!({"clientFeatures": [FEATURE], "since_version": version}),
    )
    .await;
    assert_eq!(
        unchanged["reply"],
        json!({"version": list_phone["reply"]["version"], "unchanged": true})
    );

    let mut samples: Vec<(&'static str, Value)> = vec![
        ("list-phone.json", list_phone.clone()),
        ("list-local-desktop.json", list_desktop),
        (
            "list-without-feature.json",
            json!({
                "with_feature": list_phone,
                "without_feature": without_phone,
            }),
        ),
        ("unchanged.json", unchanged),
    ];

    let seen_ok = frame(
        scene.handler(),
        &phone,
        SEEN,
        json!({"noticed_at_ms": noticed_at}),
    )
    .await;
    assert_eq!(seen_ok["reply"], json!({}));
    samples.push(("seen.json", seen_ok));

    let list_after_seen = frame(scene.handler(), &phone, LIST, with_feature(json!({}))).await;
    assert!(list_after_seen["reply"].get("went_back").is_none());
    assert_eq!(
        list_after_seen["reply"]["version"],
        without_phone["reply"]["version"]
    );
    samples.push(("list-after-seen.json", list_after_seen));

    let repeated = frame(
        scene.handler(),
        &phone,
        SEEN,
        json!({"noticed_at_ms": noticed_at}),
    )
    .await;
    assert_eq!(repeated["reply"], json!({}));

    let (open_scene, open_noticed_at) = restored_once().await;
    let seen_older = frame(
        open_scene.handler(),
        &desktop,
        SEEN,
        json!({"noticed_at_ms": open_noticed_at - 1_000}),
    )
    .await;
    assert_eq!(seen_older["reply"], json!({}));
    let still_open = frame(
        open_scene.handler(),
        &desktop,
        LIST,
        with_feature(json!({})),
    )
    .await;
    assert_eq!(
        still_open["reply"]["went_back"]["noticed_at_ms"],
        json!(open_noticed_at)
    );
    samples.push((
        "seen-again.json",
        json!({
            "older_number_keeps_notice": seen_older,
            "still_open_after_older": still_open,
            "repeated_after_seen": repeated,
        }),
    ));

    // Two restores before anybody opens the line: the line names the older day
    // and carries the new `noticed_at_ms`.
    let mut two = Scene::start_fresh().await;
    let first_backup = two.snapshot("first-sunday.db");
    for step in 1..=3 {
        two.tick_at(SUNDAY + step as i64 * 4 * HOUR_MS).await;
    }
    let first_noticed_at = SUNDAY + 2 * DAY_MS;
    two.restore(&first_backup, first_noticed_at).await;
    let first_list = frame(two.handler(), &phone, LIST, with_feature(json!({}))).await;

    let later_day = SUNDAY + 4 * DAY_MS;
    two.tick_at(later_day).await;
    let second_backup = two.snapshot("later-backup.db");
    for step in 1..=4 {
        two.tick_at(later_day + step as i64 * TEN_MIN_MS).await;
    }
    let second_noticed_at = later_day + DAY_MS;
    two.restore(&second_backup, second_noticed_at).await;
    let second_list = frame(two.handler(), &phone, LIST, with_feature(json!({}))).await;
    assert_eq!(first_list["reply"]["went_back"]["to_ms"], json!(SUNDAY));
    assert_eq!(second_list["reply"]["went_back"]["to_ms"], json!(SUNDAY));
    assert_eq!(
        second_list["reply"]["went_back"]["noticed_at_ms"],
        json!(second_noticed_at)
    );
    samples.push((
        "two-restores.json",
        json!({
            "first_notice": first_list,
            "after_second_restore": second_list,
        }),
    ));

    // Bodies that are not exactly `{"noticed_at_ms": <nonnegative integer>}`.
    let (refused_scene, refused_notice_at) = restored_once().await;
    let mut refusals = Vec::new();
    for body in [
        json!({}),
        json!({"noticed_at_ms": refused_notice_at, "extra": 1}),
        json!({"noticed_at_ms": refused_notice_at.to_string()}),
        json!({"noticed_at_ms": -1}),
        Value::Null,
    ] {
        let recorded = frame(refused_scene.handler(), &phone, SEEN, body).await;
        assert_eq!(
            recorded["error"]["code"],
            json!("elicitation_invalid_request"),
            "{recorded}"
        );
        refusals.push(recorded);
    }
    let notice_still_open = frame(
        refused_scene.handler(),
        &phone,
        LIST,
        with_feature(json!({})),
    )
    .await;
    assert!(notice_still_open["reply"]["went_back"].is_object());
    samples.push((
        "refused-body.json",
        json!({
            "refusals": refusals,
            "notice_still_open": notice_still_open,
        }),
    ));

    let mut files = BTreeMap::from([("README.md", fs::read(corpus().join("README.md")).unwrap())]);
    for (name, mut sample) in samples {
        sample["tag"] = json!(CORPUS);
        let mut bytes = serde_json::to_vec_pretty(&sample).unwrap();
        bytes.push(b'\n');
        files.insert(name, bytes);
    }
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS", sums.into_bytes());
    files
}
