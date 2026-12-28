#![allow(dead_code)]

use super::served_permissions::{self as permissions, Answer, DurableFixture, Provider, Runtime};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, path::PathBuf, sync::Arc};

pub const VAULT: &str = "ridge-vault";
pub const BOT: &str = "bot-wren";
pub const AGENT: &str = "agent-juniper";
pub const REPOS: [&str; 3] = ["repo-alder", "repo-birch", "repo-cedar"];
pub const LAST_READ: &str = "last-read-permissions";
pub const DEVICE: &str = "3d47aa11bb22cc33dd44ee55ff660077";

pub fn row(id: &str, scope_label: &str, words: bool) -> Value {
    let mut row = json!({"id":id,"agent_id":AGENT,"holder":{"kind":"agent","agent_id":AGENT},
        "module":VAULT,"subject_label":"Wren bot","scope":"bot_access","scope_label":scope_label,
        "granted_at_ms":1_000_000,"service":"forgehub"});
    if words {
        row["words"] =
            json!({"subject_label":"as_written","scope_label":{"code":id.replace('-', "_")}});
    }
    row
}

pub fn rows(words: bool) -> Vec<Value> {
    let mut rows = vec![row(BOT, "Use the Wren bot", words)];
    for (id, label) in
        REPOS
            .into_iter()
            .zip(["Read Alder", "Open issues in Birch", "Write to Cedar"])
    {
        let mut dependent = row(id, label, words);
        dependent["ends_with_row"] = json!(BOT);
        rows.push(dependent);
    }
    rows
}

pub fn plugin() -> Value {
    json!({"id":"branch-view","holder":{"kind":"operator"},"module":"orchard-connect",
        "subject_label":"Branch View","scope":"read_branches","scope_label":"Read branches in the Orchard project",
        "granted_at_ms":1_000_000,"plugin":{"id":"@daybreak/branch-view","name":"Branch View"}})
}

#[derive(Clone, Copy)]
pub enum LinkCase {
    Missing,
    AgentFiltered,
    Duplicate,
    OtherHolder,
    Denial,
    DependentDenial,
    Itself,
    Chain,
    NotString,
}

impl LinkCase {
    pub fn input(self) -> (Vec<Value>, Value) {
        let mut rows = rows(false);
        rows.truncate(2);
        let mut request = json!({});
        match self {
            Self::Missing => {
                rows.remove(0);
            }
            Self::AgentFiltered => {
                rows[0]["agent_id"] = json!("agent-larch");
                request["agent_id"] = json!(AGENT);
            }
            Self::Duplicate => rows.push(rows[0].clone()),
            Self::OtherHolder => rows[0]["holder"]["agent_id"] = json!("agent-larch"),
            Self::Denial => rows[0]["effect"] = json!("deny"),
            Self::DependentDenial => rows[1]["effect"] = json!("deny"),
            Self::Itself => rows[1]["ends_with_row"] = json!(REPOS[0]),
            Self::Chain => {
                rows[0]["ends_with_row"] = json!("not-listed");
            }
            Self::NotString => rows[1]["ends_with_row"] = json!([BOT]),
        }
        (rows, request)
    }
}

pub fn provider(rows: &[Value]) -> Provider {
    let mut provider = Provider::new(VAULT, json!(rows));
    provider.display_name = Some("Ridge Vault".into());
    provider
}

pub async fn open(provider: Provider) -> DurableFixture {
    DurableFixture::open(Arc::new(Runtime::new(vec![provider])), false).await
}

pub async fn list(fixture: &DurableFixture, request: Value) -> Value {
    permissions::call(
        &fixture.handler,
        &permissions::phone(),
        "permissions.list_all",
        request,
    )
    .await
    .unwrap()
}

pub async fn list_case(case: LinkCase) -> Value {
    let (rows, request) = case.input();
    let fixture = open(provider(&rows)).await;
    let reply = list(&fixture, request.clone()).await;
    json!({"provider_rows":rows,"request":request,"reply":reply})
}

pub fn target() -> Value {
    json!({"module":VAULT,"id":BOT})
}

pub fn targets(scope: &str, target: Value) -> Value {
    json!({"scope":scope,"targets":[target]})
}

pub async fn revoke(fixture: &DurableFixture, request: Value) -> Value {
    let bind = permissions::bind(
        subc_protocol::Principal::Reserved {
            module_id: "callosum".into(),
        },
        &format!("fed-phone:{DEVICE}"),
    );
    permissions::routed_revoke(
        &fixture.handler,
        bind,
        request,
        Some(subc_client_rs::test_support::OperatorAnswer::Confirmed),
    )
    .await
    .unwrap()
}

pub async fn history(fixture: &DurableFixture) -> Value {
    let stamp = permissions::bound("callosum", &format!("fed-phone:{DEVICE}"));
    permissions::call(&fixture.handler, &stamp, "consent.history", json!({}))
        .await
        .unwrap()
}

async fn inventory_samples() -> (Value, Value) {
    let list_rows = rows(false);
    let mut vault = provider(&list_rows).durable();
    let mut plugins = Provider::new("orchard-connect", json!([plugin()])).durable();
    let bus = permissions::catalog_module("ckbus", None);
    let runtime = Runtime::new(vec![vault.clone(), plugins.clone(), bus.clone()]);
    let fixture = DurableFixture::open(Arc::new(runtime), false).await;
    let live = list(&fixture, json!({})).await;
    vault.ready = false;
    plugins.ready = false;
    fixture
        .handler
        .set_permissions_runtime(Arc::new(Runtime::new(vec![vault, plugins, bus])));
    let request = json!({"clientFeatures":[LAST_READ]});
    let last_read = list(&fixture, request.clone()).await;
    (
        json!({"request":{},"reply":live}),
        json!({"request":request,"reply":last_read}),
    )
}

async fn removal_sample(ended: Option<Value>) -> (Value, Value) {
    let rows = rows(true);
    let mut provider = provider(&rows);
    let mut provider_reply = json!({"outcome":"revoked"});
    if let Some(ended) = ended {
        provider_reply["ended"] = ended;
    }
    provider.revoke = Answer::Reply(provider_reply.clone());
    let fixture = open(provider).await;
    let request = target();
    let reply = revoke(&fixture, request.clone()).await;
    (
        json!({"request":request,"provider_reply":provider_reply,"reply":reply}),
        history(&fixture).await,
    )
}

pub fn corpus() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/permissions-linked-rows-v1")
}

pub async fn generate() -> BTreeMap<&'static str, Vec<u8>> {
    let (live, last_read) = inventory_samples().await;
    let (ended, grouped) = removal_sample(Some(json!(REPOS))).await;
    let (plain, single) = removal_sample(None).await;
    let mut files = BTreeMap::new();
    for (name, value) in [
        ("list-live.json", live),
        ("list-last-read.json", last_read),
        ("revoke-ended.json", ended),
        ("revoke-without-ended.json", plain),
        (
            "history.json",
            json!({"with_ended":grouped,"without_ended":single}),
        ),
        ("link-missing.json", list_case(LinkCase::Missing).await),
        (
            "link-agent-filtered.json",
            list_case(LinkCase::AgentFiltered).await,
        ),
        (
            "link-duplicate-id.json",
            list_case(LinkCase::Duplicate).await,
        ),
        (
            "link-other-holder.json",
            list_case(LinkCase::OtherHolder).await,
        ),
        ("link-denial.json", list_case(LinkCase::Denial).await),
        (
            "link-dependent-denial.json",
            list_case(LinkCase::DependentDenial).await,
        ),
        ("link-itself.json", list_case(LinkCase::Itself).await),
        ("link-chain.json", list_case(LinkCase::Chain).await),
        (
            "link-not-a-string.json",
            list_case(LinkCase::NotString).await,
        ),
    ] {
        let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
        bytes.push(b'\n');
        files.insert(name, bytes);
    }
    files.insert("README.md", fs::read(corpus().join("README.md")).unwrap());
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS", sums.into_bytes());
    files
}
