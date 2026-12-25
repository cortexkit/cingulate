#![allow(dead_code)]

use std::{collections::BTreeMap, fs, path::PathBuf, sync::Arc};

use ck_cingulate::Stamp;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{test_support::OperatorAnswer, RouteBindRequest};

use super::{
    deny_revoke::{record_on, routes},
    served_permissions::{call, Answer, DurableFixture, Provider, Runtime, NOW_MS},
};

pub const MODULE: &str = "cerebellum";
pub const ID: &str = "email_rule_00000000000000000000000000000001";
pub const ROW_KEY: &str = "example-email-rule";
pub const MESSAGE: &str = "The rule is removed. Apple Mail may still finish an email or draft that was already handed to it.";
const DISPLAY_NAME: &str = "Browser and Computer Use";

pub fn corpus() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/permissions-save-unconfirmed-v1")
}

fn row() -> Value {
    json!({"id":ID,"module":MODULE,"agent_id":"agent-alf",
        "holder":{"kind":"agent","agent_id":"agent-alf","label":"Alf"},
        "subject_label":"Send email","scope":"target_rule",
        "scope_label":"Sending email to example.test","granted_at_ms":1_000_000})
}

fn runtime(rows: Value, reply: Value) -> Arc<Runtime> {
    let mut provider = Provider::new(MODULE, rows).durable();
    provider.display_name = Some(DISPLAY_NAME.into());
    provider.revoke = Answer::Reply(reply);
    Arc::new(Runtime::new(vec![provider]))
}

pub fn single_params() -> Value {
    json!({"module":MODULE,"id":ID})
}

fn targets_params() -> Value {
    json!({"targets":[{"module":MODULE,"id":ID,"row_key":ROW_KEY}],"scope":"this_computer"})
}

fn save_unconfirmed(message: &str) -> Value {
    json!({"outcome":"save_unconfirmed","message":message})
}

pub async fn record(bind: RouteBindRequest, params: Value, reply: Value) -> Value {
    let runtime = runtime(json!([row()]), reply);
    let fixture = DurableFixture::open(runtime.clone(), false).await;
    record_on(&fixture, &runtime, bind, params, OperatorAnswer::Confirmed).await
}

async fn sequence(bind: RouteBindRequest) -> Value {
    let unconfirmed = runtime(json!([row()]), save_unconfirmed(MESSAGE));
    let fixture = DurableFixture::open(unconfirmed.clone(), false).await;
    let stamp = Stamp::from_bind(&bind);
    let list = || async {
        call(&fixture.handler, &stamp, "permissions.list_all", json!({}))
            .await
            .unwrap()
    };
    let revoke = || async {
        record_on(
            &fixture,
            &unconfirmed,
            bind.clone(),
            single_params(),
            OperatorAnswer::Confirmed,
        )
        .await
    };

    let before = list().await;
    let first = revoke().await;
    let pending = list().await;
    let repeated = revoke().await;
    let confirmation = json!({"revoke_id":first["published"][0]["revoke_id"],"grant_id":ID,
        "outcome":"revoked","applied_at_ms":NOW_MS});

    let gone = runtime(json!([]), json!({"outcome":"not_found"}));
    fixture.handler.set_permissions_runtime(gone.clone());
    fixture
        .handler
        .ingest_grant_revoke_confirmation(MODULE, &serde_json::to_vec(&confirmation).unwrap())
        .await
        .unwrap();
    let after = list().await;
    let pending_count: i64 = fixture
        .sql()
        .query_row(
            "SELECT COUNT(*) FROM grant_revokes WHERE confirmed_at_ms IS NULL",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        pending_count, 0,
        "the feed confirmation clears the pending revoke"
    );

    let last = record_on(
        &fixture,
        &gone,
        bind,
        single_params(),
        OperatorAnswer::Confirmed,
    )
    .await;
    json!({"inventory_before_revoke":before,"revoke":first,"inventory_revoke_pending":pending,
        "repeated_revoke":repeated,"confirmation":confirmation,
        "inventory_after_confirmation":after,"last_revoke":last})
}

pub async fn cases() -> BTreeMap<String, Value> {
    // Every test of a program reads the same samples, so they are recorded once.
    static ONCE: tokio::sync::OnceCell<BTreeMap<String, Value>> =
        tokio::sync::OnceCell::const_new();
    ONCE.get_or_init(record_cases).await.clone()
}

async fn record_cases() -> BTreeMap<String, Value> {
    let mut cases = BTreeMap::new();
    for (route, bind) in routes().into_iter().filter(|(route, _)| *route != "ck") {
        cases.insert(
            format!("revoke-{route}"),
            record(bind.clone(), single_params(), save_unconfirmed(MESSAGE)).await,
        );
        cases.insert(
            format!("targets-{route}"),
            record(bind.clone(), targets_params(), save_unconfirmed(MESSAGE)).await,
        );
        if route == "local-desktop" {
            cases.insert(
                "sequence-local-desktop".into(),
                sequence(bind.clone()).await,
            );
            cases.insert(
                "invalid-message".into(),
                record(bind, single_params(), save_unconfirmed("Two\nlines")).await,
            );
        }
    }
    cases
}

pub async fn generate() -> BTreeMap<&'static str, Vec<u8>> {
    let sample = json!({"provider":{"module":MODULE,"display_name":DISPLAY_NAME,"rows":[row()]},
        "cases":cases().await});
    let mut cases = serde_json::to_vec_pretty(&sample).unwrap();
    cases.push(b'\n');
    let mut files = BTreeMap::from([
        ("README.md", fs::read(corpus().join("README.md")).unwrap()),
        ("cases.json", cases),
    ]);
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS", sums.into_bytes());
    files
}
