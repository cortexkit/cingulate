//! Checks for shared permissions on the Permissions page: the rows that stay
//! after a removal, and `fleet.revoke_all` and its relation to
//! `scope_unsupported` on `permissions.revoke` with `scope: "all_computers"`.
//! The member promises only one direction: where `revoke_all: true` appears, an
//! `all_computers` removal is accepted. A row without it may still accept a
//! repeated removal that is already queued.

use crate::served_permissions;

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use ck_cingulate::{manifest, PermissionsCallError, PermissionsCatalog, PermissionsRuntime};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::test_support::OperatorAnswer;

use served_permissions::{
    call, catalog_module, confirmed_phone_revoke, phone, phone_bind, routed_revoke, row,
    DurableFixture, Provider, Runtime, NOW_MS,
};

const MODULE: &str = "plexus";
const LOCAL: &str = "0000000000000000000000000000000a";
const PEER: &str = "0000000000000000000000000000000b";
const LIST: &str = "permissions.list_all";
const LAST_READ_FEATURE: &str = "last-read-permissions";
const FLEET_CAPABILITY: &str = "grant-revoke-fleet/v1";
const DURABLE_CAPABILITY: &str = "grant-revoke/v1";
const REVOKE_ALL_CAPABILITY: &str = "permissions-revoke-all/v1";

/// Keyed by (record id, record digest); an absent entry means `known: false`.
type Statuses = Arc<Mutex<BTreeMap<(String, String), Vec<Value>>>>;

struct TestRuntime {
    inner: Runtime,
    statuses: Statuses,
}

#[async_trait]
impl PermissionsRuntime for TestRuntime {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        self.inner.catalog().await
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        match (module, method) {
            ("callosum", "callosum.fleet_record_status") => {
                let statuses = self.statuses.lock().unwrap();
                let records: Vec<Value> = params["records"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|record| {
                        let key = (
                            record["id"].as_str().unwrap().to_owned(),
                            record["digest"].as_str().unwrap().to_owned(),
                        );
                        match statuses.get(&key) {
                            Some(targets) => json!({
                                "id":record["id"],"digest":record["digest"],
                                "known":true,"targets":targets
                            }),
                            None => json!({
                                "id":record["id"],"digest":record["digest"],
                                "known":false
                            }),
                        }
                    })
                    .collect();
                Ok(json!({"records":records}))
            }
            ("callosum", "callosum.computers_read") => Ok(json!({
                "self":{"machine_id":LOCAL,"fingerprint":LOCAL,"name":"My Computer"},
                "computers":[{"machine_id":PEER,"fingerprint":PEER,"name":"Juniper"}]
            })),
            _ => self.inner.call(module, method, params).await,
        }
    }
}

/// How the message bus and catalog completeness marker appear to Approvals.
#[derive(Clone, Copy)]
enum Bus {
    /// `ckbus` is listed and ready, and the catalog is complete.
    Listed,
    /// `ckbus` is listed but not ready. A listed bus still counts as installed.
    ListedNotReady,
    /// `ckbus` is listed while the rest of the catalog is incomplete.
    ListedIncomplete,
    /// `ckbus` is not listed and `catalog_complete` is true: bus is absent.
    ProvablyAbsent,
    /// `ckbus` is not listed and the older catalog has no completeness marker.
    Unmarked,
    /// `ckbus` is not listed and `catalog_complete` is false: no bus proof yet.
    UnlistedIncomplete,
}

impl Bus {
    fn listed(self) -> bool {
        matches!(
            self,
            Self::Listed | Self::ListedNotReady | Self::ListedIncomplete
        )
    }

    fn complete(self) -> Option<bool> {
        match self {
            Self::Listed | Self::ListedNotReady | Self::ProvablyAbsent => Some(true),
            Self::ListedIncomplete | Self::UnlistedIncomplete => Some(false),
            Self::Unmarked => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Listed => "listed",
            Self::ListedNotReady => "listed-not-ready",
            Self::ListedIncomplete => "listed-incomplete-catalog",
            Self::ProvablyAbsent => "provably-absent",
            Self::Unmarked => "unmarked-catalog",
            Self::UnlistedIncomplete => "unlisted-incomplete-catalog",
        }
    }
}

fn guard(rows: Vec<Value>, fleet_cap: bool, durable_cap: bool, ready: bool) -> Provider {
    let mut provider = Provider::new(MODULE, json!(rows));
    if durable_cap {
        provider.capabilities.push(DURABLE_CAPABILITY.into());
    }
    if fleet_cap {
        provider.capabilities.push(FLEET_CAPABILITY.into());
    }
    provider.ready = ready;
    provider
}

fn runtime(
    rows: Vec<Value>,
    fleet_cap: bool,
    durable_cap: bool,
    ready: bool,
    bus: Bus,
    statuses: &Statuses,
) -> Arc<TestRuntime> {
    let mut providers = vec![guard(rows, fleet_cap, durable_cap, ready)];
    if bus.listed() {
        let mut entry = catalog_module("ckbus", None);
        entry.ready = matches!(bus, Bus::Listed | Bus::ListedIncomplete);
        providers.push(entry);
    }
    let mut inner = Runtime::new(providers);
    inner.catalog_complete = bus.complete();
    Arc::new(TestRuntime {
        inner,
        statuses: statuses.clone(),
    })
}

fn fleet_row(id: &str, key_part: &str, number: u64) -> Value {
    let mut row = row(MODULE, id, "agent-alf");
    row["fleet"] = json!({
        "grant_id":format!("{number:032x}"),
        "record_digest":format!("{:064x}", number + 1_000),
        "row_key":format!("computer|connection:{key_part}|*"),
        "computers":[LOCAL, PEER],
    });
    row
}

fn new_statuses() -> Statuses {
    Arc::new(Mutex::new(BTreeMap::new()))
}

async fn open_fixture(runtime: Arc<TestRuntime>) -> DurableFixture {
    DurableFixture::open_with_machine(runtime, false, Some(LOCAL)).await
}

async fn list(handler: &ck_cingulate::Handler, params: Value) -> Value {
    call(handler, &phone(), LIST, params).await.unwrap()
}

fn module_entry<'a>(reply: &'a Value, module: &str) -> &'a Value {
    reply["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["module"] == module)
        .unwrap()
}

fn find_row<'a>(rows: &'a Value, id: &str) -> &'a Value {
    rows.as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == id)
        .unwrap()
}

/// Returns true only when `revoke_all: true` is present, failing on `false`.
fn marker_present(row: &Value) -> bool {
    match row.get("fleet").and_then(|fleet| fleet.get("revoke_all")) {
        None => false,
        Some(value) => {
            assert_eq!(value, &json!(true), "revoke_all must only ever be true");
            true
        }
    }
}

/// Revoke `scope: "all_computers"` the way an app builds it from a listed row.
async fn revoke_all_of_row(
    fixture: &DurableFixture,
    listed_row: &Value,
    confirm: bool,
) -> Result<Value, Value> {
    let mut target = json!({"module":listed_row["module"],"id":listed_row["id"]});
    if listed_row.get("fleet").is_some() {
        target["grant_id"] = listed_row["fleet"]["grant_id"].clone();
        target["row_key"] = listed_row["fleet"]["row_key"].clone();
    }
    let request = json!({"scope":"all_computers","targets":[target]});
    let answer = confirm.then_some(OperatorAnswer::Confirmed);
    routed_revoke(&fixture.handler, phone_bind(), request, answer).await
}

fn hashed_version(reply: &Value) -> String {
    let mut modules = reply["modules"].clone();
    for entry in modules.as_array_mut().unwrap() {
        if let Some(last_read) = entry.get_mut("last_read").and_then(Value::as_object_mut) {
            last_read.remove("read_at_ms");
        }
    }
    format!("{:x}", Sha256::digest(serde_jcs::to_vec(&modules).unwrap()))
}

fn scope_unsupported(reply: &Result<Value, Value>) -> bool {
    reply
        .as_ref()
        .ok()
        .and_then(|value| value["results"][0]["code"].as_str())
        == Some("scope_unsupported")
}

fn assert_refused_with_scope_unsupported(reply: &Result<Value, Value>) {
    let value = reply
        .as_ref()
        .expect("scope_unsupported is a per-target refusal");
    assert_eq!(value["results"][0]["outcome"], "refused");
    assert_eq!(value["results"][0]["code"], "scope_unsupported");
}

fn assert_accepted_as_pending(reply: &Result<Value, Value>) {
    let value = reply
        .as_ref()
        .expect("accepted revoke is a reply, not an error");
    assert_eq!(value["results"][0]["outcome"], "pending", "{reply:?}");
    assert!(value["results"][0].get("code").is_none(), "{reply:?}");
}

#[test]
fn approvals_declares_permissions_revoke_all_capability() {
    let capabilities = manifest().capabilities.unwrap();
    assert!(capabilities
        .provides
        .iter()
        .any(|cap| cap == REVOKE_ALL_CAPABILITY));
}

#[tokio::test(start_paused = true)]
async fn marker_present_on_live_last_read_and_local_kept_rows() {
    // Live row, plus a local row on the same guard that must not carry it.
    let live = fleet_row("shared-live", "sharedlive", 1);
    let local = row(MODULE, "local-live", "agent-alf");
    let statuses = new_statuses();
    let fixture = open_fixture(runtime(
        vec![live, local],
        true,
        true,
        true,
        Bus::Listed,
        &statuses,
    ))
    .await;
    let params = json!({"clientFeatures":[LAST_READ_FEATURE]});
    let reply = list(&fixture.handler, params.clone()).await;
    assert_eq!(reply["version"], hashed_version(&reply));
    let grants = &module_entry(&reply, MODULE)["grants"];
    assert!(marker_present(find_row(grants, "shared-live")));
    assert!(find_row(grants, "local-live").get("fleet").is_none());

    // Stopped holder: the remembered last_read row keeps the marker.
    fixture.handler.set_permissions_runtime(runtime(
        vec![fleet_row("shared-live", "sharedlive", 1)],
        true,
        true,
        false,
        Bus::Listed,
        &statuses,
    ));
    let stopped = list(&fixture.handler, params).await;
    let module = module_entry(&stopped, MODULE);
    assert_eq!(module["status"], "unreachable");
    assert_eq!(stopped["version"], hashed_version(&stopped));
    let last_read_grants = &module["last_read"]["grants"];
    assert!(marker_present(find_row(last_read_grants, "shared-live")));

    // Kept row from a local-only removal: its revoke scope is this_computer.
    let kept_fixture = open_fixture(runtime(
        vec![fleet_row("shared-kept-local", "sharedkept", 2)],
        true,
        true,
        true,
        Bus::Listed,
        &new_statuses(),
    ))
    .await;
    let request = json!({"scope":"this_computer","targets":[{
        "module":MODULE,"id":"shared-kept-local",
        "grant_id":format!("{:032x}", 2),"row_key":"computer|connection:sharedkept|*"
    }]});
    let removed = confirmed_phone_revoke(&kept_fixture.handler, request)
        .await
        .unwrap();
    assert_eq!(removed["results"][0]["outcome"], "revoked");
    // The guard no longer lists the row, so Approvals serves it from its kept copy.
    kept_fixture.handler.set_permissions_runtime(runtime(
        vec![],
        true,
        true,
        true,
        Bus::Listed,
        &new_statuses(),
    ));
    let listed = list(&kept_fixture.handler, json!({})).await;
    let grants = &module_entry(&listed, MODULE)["grants"];
    assert_eq!(grants.as_array().unwrap().len(), 1);
    let kept_row = find_row(grants, "shared-kept-local");
    assert_eq!(kept_row["revoke"]["scope"], "this_computer");
    assert!(marker_present(kept_row));
}

#[tokio::test]
async fn links_use_the_kept_rows_in_the_final_inventory_and_reject_a_replacement_duplicate() {
    let statuses = new_statuses();
    let parent = fleet_row("bot", "bot", 10);
    let mut dependent = row(MODULE, "repo", "agent-alf");
    dependent["ends_with_row"] = json!("bot");
    let provider = |rows| runtime(rows, true, true, true, Bus::Listed, &statuses);
    let fixture = open_fixture(provider(vec![parent, dependent.clone()])).await;
    let live = list(&fixture.handler, json!({})).await;
    let parent = find_row(&module_entry(&live, MODULE)["grants"], "bot");
    let removed = revoke_all_of_row(&fixture, parent, true).await.unwrap();
    assert_eq!(removed["results"][0]["outcome"], "pending");

    fixture
        .handler
        .set_permissions_runtime(provider(vec![dependent.clone()]));
    let page = list(&fixture.handler, json!({})).await;
    let grants = &module_entry(&page, MODULE)["grants"];
    assert_eq!(find_row(grants, "bot")["revoke"]["scope"], "all_computers");
    assert_eq!(find_row(grants, "repo"), &dependent);

    let replacement = fleet_row("bot", "bot", 11);
    fixture
        .handler
        .set_permissions_runtime(provider(vec![dependent.clone(), replacement]));
    let page = list(&fixture.handler, json!({})).await;
    let grants = &module_entry(&page, MODULE)["grants"];
    assert_eq!(
        grants
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["id"] == "bot")
            .count(),
        2
    );
    dependent.as_object_mut().unwrap().remove("ends_with_row");
    assert_eq!(find_row(grants, "repo"), &dependent);
}

#[tokio::test(start_paused = true)]
async fn marker_missing_for_capability_bus_and_row_exclusions() {
    for (fleet_cap, durable_cap) in [(false, true), (true, false), (false, false)] {
        let fixture = open_fixture(runtime(
            vec![
                fleet_row("shared", "shared", 10),
                row(MODULE, "plain", "agent-alf"),
            ],
            fleet_cap,
            durable_cap,
            true,
            Bus::Listed,
            &new_statuses(),
        ))
        .await;
        let reply = list(&fixture.handler, json!({})).await;
        let grants = &module_entry(&reply, MODULE)["grants"];
        assert!(!marker_present(find_row(grants, "shared")));
    }

    // A row without fleet has no marker even when the guard has both capabilities.
    let fixture = open_fixture(runtime(
        vec![row(MODULE, "plain", "agent-alf")],
        true,
        true,
        true,
        Bus::Listed,
        &new_statuses(),
    ))
    .await;
    let reply = list(&fixture.handler, json!({})).await;
    assert!(!marker_present(find_row(
        &module_entry(&reply, MODULE)["grants"],
        "plain"
    )));

    // When a complete catalog does not list the message bus, the bus is provably
    // absent, so no row offers removal on all computers.
    for (fleet_cap, durable_cap) in [(false, false), (false, true), (true, false), (true, true)] {
        let fixture = open_fixture(runtime(
            vec![fleet_row("shared", "shared", 11)],
            fleet_cap,
            durable_cap,
            true,
            Bus::ProvablyAbsent,
            &new_statuses(),
        ))
        .await;
        let reply = list(&fixture.handler, json!({})).await;
        assert!(
            !marker_present(find_row(&module_entry(&reply, MODULE)["grants"], "shared")),
            "provably absent bus with capabilities ({fleet_cap}, {durable_cap})"
        );
    }

    // While the catalog is incomplete and no bus is listed, no row carries the
    // marker. A durable guard is refused with permissions_unavailable before
    // preflight (the app retries once the catalog settles); a non-durable guard
    // reaches preflight and refuses with scope_unsupported.
    for (fleet_cap, durable_cap) in [(false, false), (false, true), (true, false), (true, true)] {
        let fixture = open_fixture(runtime(
            vec![fleet_row("shared", "shared", 12)],
            fleet_cap,
            durable_cap,
            true,
            Bus::UnlistedIncomplete,
            &new_statuses(),
        ))
        .await;
        let reply = list(&fixture.handler, json!({})).await;
        let row = find_row(&module_entry(&reply, MODULE)["grants"], "shared");
        assert!(!marker_present(row));
        let outcome = revoke_all_of_row(&fixture, row, false).await;
        if durable_cap {
            let error =
                outcome.expect_err("incomplete catalog refuses durable all_computers early");
            assert_eq!(error["code"], "permissions_unavailable", "{error}");
        } else {
            assert_refused_with_scope_unsupported(&outcome);
        }
    }
}

/// Queue an `all_computers` removal of a shared row, remove it from the guard's
/// live list, and bring it to one of the kept-removal states.
async fn kept_all_computers_fixture(state: &str) -> DurableFixture {
    let row = fleet_row("shared-kept-all", "sharedkeptall", 20);
    let grant_id = row["fleet"]["grant_id"].as_str().unwrap().to_owned();
    let statuses = new_statuses();
    let fixture = open_fixture(runtime(vec![row], true, true, true, Bus::Listed, &statuses)).await;
    let before = list(&fixture.handler, json!({})).await;
    assert!(marker_present(find_row(
        &module_entry(&before, MODULE)["grants"],
        "shared-kept-all"
    )));

    let request = json!({"scope":"all_computers","targets":[{
        "module":MODULE,"id":"shared-kept-all","grant_id":grant_id,
        "row_key":"computer|connection:sharedkeptall|*"
    }]});
    let queued = confirmed_phone_revoke(&fixture.handler, request)
        .await
        .unwrap();
    assert_eq!(queued["results"][0]["outcome"], "pending");
    let event = serde_json::to_value(&fixture.publisher.calls.lock().unwrap()[0]).unwrap();

    // Stand in for a fleet removal record Approvals later learned about.
    let removal_id = format!("{:032x}", 77);
    let removal_digest = "4".repeat(64);
    {
        let mut map = statuses.lock().unwrap();
        map.insert(
            (removal_id.clone(), removal_digest.clone()),
            vec![
                json!({"machine_id":LOCAL,"state":"queued"}),
                json!({"machine_id":PEER,"state":"queued"}),
            ],
        );
    }

    let mut confirmation = json!({
        "revoke_id":event["revoke_id"],"grant_id":event["grant_id"],
        "outcome":"revoked","applied_at_ms":NOW_MS
    });
    match state {
        "pending" | "unrecorded" => {}
        "failed" => {
            confirmation["fleet_error"] = json!({"code":"signer_refused"});
        }
        "complete" => {
            confirmation["fleet_revoke"] = json!({"id":removal_id,"digest":removal_digest});
            statuses.lock().unwrap().insert(
                (removal_id, removal_digest),
                vec![
                    json!({"machine_id":LOCAL,"state":"applied","result_at_ms":NOW_MS - 2,"revision":1}),
                    json!({"machine_id":PEER,"state":"applied","result_at_ms":NOW_MS - 1,"revision":2}),
                ],
            );
        }
        other => panic!("unknown kept state {other}"),
    }
    if state != "pending" {
        fixture
            .handler
            .ingest_grant_revoke_confirmation(MODULE, &serde_json::to_vec(&confirmation).unwrap())
            .await
            .unwrap();
    }

    fixture.handler.set_permissions_runtime(runtime(
        vec![],
        true,
        true,
        true,
        Bus::Listed,
        &statuses,
    ));
    fixture
}

#[tokio::test(start_paused = true)]
async fn marker_missing_on_kept_all_computers_rows_pending_failed_complete() {
    for state in ["pending", "failed", "unrecorded", "complete"] {
        let fixture = kept_all_computers_fixture(state).await;
        let reply = list(&fixture.handler, json!({})).await;
        let grants = &module_entry(&reply, MODULE)["grants"];
        assert_eq!(grants.as_array().unwrap().len(), 1, "{state}");
        let row = find_row(grants, "shared-kept-all");
        assert_eq!(row["revoke"]["scope"], "all_computers", "{state}");
        assert!(row.get("fleet").is_some(), "{state}");
        assert!(!marker_present(row), "{state}");
        match state {
            "pending" => {
                assert!(row["revoke"].get("complete").is_none());
                assert!(row["revoke"].get("failed").is_none());
            }
            "failed" => assert_eq!(row["revoke"]["failed"], json!({"code":"signer_refused"})),
            "unrecorded" => {
                assert_eq!(row["revoke"]["failed"], json!({"code":"no_removal_record"}))
            }
            "complete" => assert_eq!(row["revoke"]["complete"], true),
            _ => unreachable!(),
        }

        // Repeating the removal is harmless (idempotent) rather than a
        // scope_unsupported refusal: the row already has nothing left to offer.
        let repeated = revoke_all_of_row(&fixture, row, true).await;
        assert_accepted_as_pending(&repeated);
        // Only a removal that nobody can account for is sent again.
        let sent = fixture.publisher.calls.lock().unwrap().clone();
        assert_eq!(
            sent.len(),
            if state == "unrecorded" { 2 } else { 1 },
            "{state}"
        );
        if let [first, second] = &sent[..] {
            assert_ne!(first.revoke_id, second.revoke_id);
            assert_eq!(first.fleet, second.fleet);
            let waiting = list(&fixture.handler, json!({})).await;
            let row = find_row(&module_entry(&waiting, MODULE)["grants"], "shared-kept-all");
            assert!(row["revoke"].get("failed").is_none());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn guard_supplied_revoke_all_never_changes_the_listing() {
    // Eligible guard: provider-supplied true or false is replaced by Approvals'
    // own value, so the reply equals one from a guard that sent neither.
    let clean_rows = vec![
        fleet_row("row-a", "rowa", 31),
        fleet_row("row-b", "rowb", 32),
    ];
    let mut forged_rows = clean_rows.clone();
    forged_rows[0]["fleet"]["revoke_all"] = json!(true);
    forged_rows[1]["fleet"]["revoke_all"] = json!(false);

    let clean_reply = list(
        &open_fixture(runtime(
            clean_rows.clone(),
            true,
            true,
            true,
            Bus::Listed,
            &new_statuses(),
        ))
        .await
        .handler,
        json!({}),
    )
    .await;
    let forged_fixture = open_fixture(runtime(
        forged_rows,
        true,
        true,
        true,
        Bus::Listed,
        &new_statuses(),
    ))
    .await;
    let forged = list(&forged_fixture.handler, json!({})).await;
    assert_eq!(
        forged, clean_reply,
        "guard-supplied revoke_all changes live listing"
    );
    for grant in module_entry(&forged, MODULE)["grants"].as_array().unwrap() {
        assert!(marker_present(grant));
    }

    // Non-eligible guard or bus state: guard-supplied true is stripped and the
    // reply is identical to a guard that never sent the member.
    for (name, fleet_cap, durable_cap, bus) in [
        ("no fleet capability", false, true, Bus::Listed),
        ("no durable capability", true, false, Bus::Listed),
        ("no capabilities", false, false, Bus::Listed),
        ("bus provably absent", true, true, Bus::ProvablyAbsent),
        ("incomplete catalog", true, true, Bus::UnlistedIncomplete),
    ] {
        let clean_row = fleet_row("row-a", "rowa", 33);
        let mut forged_row = clean_row.clone();
        forged_row["fleet"]["revoke_all"] = json!(true);

        let clean_reply = list(
            &open_fixture(runtime(
                vec![clean_row],
                fleet_cap,
                durable_cap,
                true,
                bus,
                &new_statuses(),
            ))
            .await
            .handler,
            json!({}),
        )
        .await;
        let forged_reply = list(
            &open_fixture(runtime(
                vec![forged_row],
                fleet_cap,
                durable_cap,
                true,
                bus,
                &new_statuses(),
            ))
            .await
            .handler,
            json!({}),
        )
        .await;
        assert_eq!(forged_reply, clean_reply, "{name}");
        assert!(!marker_present(find_row(
            &module_entry(&forged_reply, MODULE)["grants"],
            "row-a"
        )));
    }

    // last_read rows pass through join_grant too: a guard-sent value never
    // survives, whether the guard declared fleet revocation or not.
    for (fleet_cap, expected_marker) in [(true, true), (false, false)] {
        let mut sent_row = fleet_row("row-a", "rowa", 34);
        sent_row["fleet"]["revoke_all"] = json!(false);
        let statuses = new_statuses();
        let fixture = open_fixture(runtime(
            vec![sent_row],
            fleet_cap,
            true,
            true,
            Bus::Listed,
            &statuses,
        ))
        .await;
        list(
            &fixture.handler,
            json!({"clientFeatures":[LAST_READ_FEATURE]}),
        )
        .await;
        fixture.handler.set_permissions_runtime(runtime(
            vec![],
            fleet_cap,
            true,
            false,
            Bus::Listed,
            &statuses,
        ));
        let stopped = list(
            &fixture.handler,
            json!({"clientFeatures":[LAST_READ_FEATURE]}),
        )
        .await;
        let last_read_row = find_row(
            &module_entry(&stopped, MODULE)["last_read"]["grants"],
            "row-a",
        );
        assert_eq!(marker_present(last_read_row), expected_marker);
    }
}

#[tokio::test(start_paused = true)]
async fn marker_and_scope_unsupported_agree_across_capabilities_and_bus() {
    let buses = [
        Bus::Listed,
        Bus::ListedNotReady,
        Bus::ListedIncomplete,
        Bus::ProvablyAbsent,
        Bus::Unmarked,
    ];
    for bus in buses {
        for (fleet_cap, durable_cap) in [(false, false), (false, true), (true, false), (true, true)]
        {
            let context = format!(
                "bus={} fleet_cap={fleet_cap} durable_cap={durable_cap}",
                bus.label()
            );
            let fixture = open_fixture(runtime(
                vec![
                    fleet_row("shared", "shared", 40),
                    row(MODULE, "local-only", "agent-alf"),
                ],
                fleet_cap,
                durable_cap,
                true,
                bus,
                &new_statuses(),
            ))
            .await;

            // List first; an app offers "On all computers" only on marked rows.
            let listed = list(&fixture.handler, json!({})).await;
            assert_eq!(listed["version"], hashed_version(&listed), "{context}");
            let grants = &module_entry(&listed, MODULE)["grants"];
            let shared = find_row(grants, "shared");
            let local_only = find_row(grants, "local-only");
            assert!(!marker_present(local_only), "{context}");

            // A row without fleet metadata always answers scope_unsupported,
            // before confirmation and without touching the provider.
            let local_reply = revoke_all_of_row(&fixture, local_only, false).await;
            assert_refused_with_scope_unsupported(&local_reply);
            assert!(scope_unsupported(&local_reply), "{context}");

            let marked = marker_present(shared);
            let shared_reply = revoke_all_of_row(&fixture, shared, marked).await;
            assert!(shared_reply.is_ok(), "{context}: {shared_reply:?}");
            assert_eq!(
                scope_unsupported(&shared_reply),
                !marked,
                "marker and scope_unsupported must agree: {context}, reply {shared_reply:?}"
            );
            if marked {
                assert_accepted_as_pending(&shared_reply);
            } else {
                assert_refused_with_scope_unsupported(&shared_reply);
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn last_read_marker_and_scope_unsupported_agree() {
    // last_read is served only for durable guards when a complete catalog has
    // not proven the message bus absent and an unlisted incomplete catalog is
    // not blocking durable revokes. Within those bus states the marker and
    // scope_unsupported agree on the remembered fleet row.
    let buses = [
        Bus::Listed,
        Bus::ListedNotReady,
        Bus::ListedIncomplete,
        Bus::Unmarked,
    ];
    for bus in buses {
        for (fleet_cap, durable_cap) in [(false, false), (false, true), (true, false), (true, true)]
        {
            let context = format!(
                "bus={} fleet_cap={fleet_cap} durable_cap={durable_cap}",
                bus.label()
            );
            let statuses = new_statuses();
            let fixture = open_fixture(runtime(
                vec![fleet_row("shared", "shared", 50)],
                fleet_cap,
                durable_cap,
                true,
                bus,
                &statuses,
            ))
            .await;
            let params = json!({"clientFeatures":[LAST_READ_FEATURE]});
            let live = list(&fixture.handler, params.clone()).await;
            assert!(
                marker_present(find_row(&module_entry(&live, MODULE)["grants"], "shared"))
                    == (fleet_cap && durable_cap)
            );

            fixture.handler.set_permissions_runtime(runtime(
                vec![fleet_row("shared", "shared", 50)],
                fleet_cap,
                durable_cap,
                false,
                bus,
                &statuses,
            ));
            let stopped = list(&fixture.handler, params).await;
            let module = module_entry(&stopped, MODULE);
            if !durable_cap {
                assert!(module.get("last_read").is_none(), "{context}");
                continue;
            }

            let remembered = find_row(&module["last_read"]["grants"], "shared");
            let marked = marker_present(remembered);
            assert_eq!(marked, fleet_cap && durable_cap, "{context}");
            let reply = revoke_all_of_row(&fixture, remembered, marked).await;
            assert_eq!(
                scope_unsupported(&reply),
                !marked,
                "last_read marker and scope_unsupported must agree: {context}, reply {reply:?}"
            );
            if marked {
                assert_accepted_as_pending(&reply);
            } else {
                assert_refused_with_scope_unsupported(&reply);
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_removal_that_no_stopped_guard_can_receive_asks_nobody_to_verify() {
    for bus in [Bus::Listed, Bus::Unmarked, Bus::ProvablyAbsent] {
        let plain = row(MODULE, "plain", "agent-alf");
        let runtime = runtime(vec![plain], false, false, false, bus, &new_statuses());
        let fixture = open_fixture(runtime).await;
        let request = json!({"scope":"this_computer","targets":[{"module":MODULE,"id":"plain"}]});
        // `None`: the fixture fails if the daemon is asked to confirm anything.
        let reply = routed_revoke(&fixture.handler, phone_bind(), request, None)
            .await
            .unwrap();
        assert_eq!(
            reply["results"][0]["outcome"],
            "module_unreachable",
            "{}",
            bus.label()
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_single_removal_keeps_the_permission_it_just_read() {
    // The page last read grant 60. The module that holds the permission has
    // replaced it by grant 61 since then.
    for page_was_read in [false, true] {
        let statuses = new_statuses();
        let old = fleet_row("shared", "shared", 60);
        let old = runtime(vec![old], true, true, true, Bus::Listed, &statuses);
        let fixture = open_fixture(old).await;
        if page_was_read {
            list(&fixture.handler, json!({})).await;
        }
        let set = |rows| {
            let runtime = runtime(rows, true, true, true, Bus::Listed, &statuses);
            fixture.handler.set_permissions_runtime(runtime);
        };
        set(vec![fleet_row("shared", "shared", 61)]);
        let request = json!({"module":MODULE,"id":"shared"});
        let reply = confirmed_phone_revoke(&fixture.handler, request).await;
        assert_eq!(reply.unwrap()["outcome"], "revoked");

        set(vec![]);
        let listed = list(&fixture.handler, json!({})).await;
        let kept = find_row(&module_entry(&listed, MODULE)["grants"], "shared");
        assert_eq!(kept["fleet"]["grant_id"], format!("{:032x}", 61));
        assert_eq!(kept["revoke"]["scope"], "this_computer");
    }
}

#[tokio::test(start_paused = true)]
async fn a_listed_permission_that_a_guard_kept_can_be_removed_everywhere_again() {
    let statuses = new_statuses();
    let kept = vec![fleet_row("shared", "shared", 70)];
    let fixture = open_fixture(runtime(kept, true, true, true, Bus::Listed, &statuses)).await;
    for sent in 1..=2 {
        let listed = list(&fixture.handler, json!({})).await;
        let row = find_row(&module_entry(&listed, MODULE)["grants"], "shared");
        assert!(marker_present(row) && row.get("revoke_pending").is_none());
        assert_accepted_as_pending(&revoke_all_of_row(&fixture, row, true).await);

        let events = fixture.publisher.calls.lock().unwrap().clone();
        assert_eq!(events.len(), sent);
        let confirmation = json!({"revoke_id":events[sent - 1].revoke_id,"grant_id":"shared",
            "outcome":"kept_regranted","applied_at_ms":NOW_MS});
        let confirmation = serde_json::to_vec(&confirmation).unwrap();
        fixture
            .handler
            .ingest_grant_revoke_confirmation(MODULE, &confirmation)
            .await
            .unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn a_module_that_went_back_to_an_older_version_does_not_settle_a_removal_everywhere() {
    let statuses = new_statuses();
    let module = |fleet| {
        let kept = vec![fleet_row("shared", "shared", 70)];
        runtime(kept, fleet, true, true, Bus::Listed, &statuses)
    };
    let fixture = open_fixture(module(true)).await;
    let listed = list(&fixture.handler, json!({})).await;
    let row = find_row(&module_entry(&listed, MODULE)["grants"], "shared").clone();
    assert_accepted_as_pending(&revoke_all_of_row(&fixture, &row, true).await);
    let first = fixture.publisher.calls.lock().unwrap()[0].clone();
    // An answer to the removal that was sent last.
    let confirm = || async {
        let last = fixture.publisher.calls.lock().unwrap().last().cloned();
        let confirmation = json!({"revoke_id":last.unwrap().revoke_id,"grant_id":"shared",
            "outcome":"not_found","applied_at_ms":NOW_MS});
        let confirmation = serde_json::to_vec(&confirmation).unwrap();
        fixture
            .handler
            .ingest_grant_revoke_confirmation(MODULE, &confirmation)
            .await
            .unwrap();
        let listed = list(&fixture.handler, json!({})).await;
        find_row(&module_entry(&listed, MODULE)["grants"], "shared")
            .get("revoke_pending")
            .is_some()
    };

    fixture.handler.set_permissions_runtime(module(false));
    assert!(confirm().await, "the older version removed nothing");
    fixture.handler.start_grant_revoke_tasks_for_test();
    tokio::time::sleep(Duration::from_secs(61)).await;
    assert_eq!(fixture.publisher.calls.lock().unwrap().len(), 1);

    // Back on the newer version: it gets the same removal again, within a minute.
    fixture.handler.set_permissions_runtime(module(true));
    tokio::time::sleep(Duration::from_secs(61)).await;
    asked_anew(&fixture, &first);
    assert!(!confirm().await, "now the answer counts");
}

#[tokio::test(start_paused = true)]
async fn an_answer_that_took_nothing_away_does_not_end_a_removal_everywhere() {
    let statuses = new_statuses();
    let still_there = vec![fleet_row("shared", "shared", 70)];
    let service = |rows| runtime(rows, true, true, true, Bus::Listed, &statuses);
    let fixture = open_fixture(service(still_there)).await;
    let page = || async {
        let listed = list(&fixture.handler, json!({})).await;
        find_row(&module_entry(&listed, MODULE)["grants"], "shared").clone()
    };
    let row = page().await;
    assert_accepted_as_pending(&revoke_all_of_row(&fixture, &row, true).await);
    let first = fixture.publisher.calls.lock().unwrap()[0].clone();
    // An older version gave this answer, and the module was updated before it is read.
    let confirmation = json!({"revoke_id":first.revoke_id,"grant_id":"shared",
        "outcome":"not_found","applied_at_ms":NOW_MS});
    let confirmation = serde_json::to_vec(&confirmation).unwrap();
    fixture
        .handler
        .ingest_grant_revoke_confirmation(MODULE, &confirmation)
        .await
        .unwrap();

    // The list can be older than the answer, so not at once.
    page().await;
    assert!(page().await.get("revoke_pending").is_none());
    fixture.set_now(NOW_MS + 3_600_000);
    page().await;
    assert!(page().await.get("revoke_pending").is_some());
    fixture.handler.start_grant_revoke_tasks_for_test();
    tokio::time::sleep(Duration::from_secs(61)).await;
    asked_anew(&fixture, &first);

    // Now the service does it, and the page follows the second request.
    let second = fixture.publisher.calls.lock().unwrap()[1].clone();
    let confirmation = json!({"revoke_id":second.revoke_id,"grant_id":"shared",
        "outcome":"revoked","applied_at_ms":NOW_MS,
        "fleet_revoke":{"id":"7".repeat(32),"digest":"4".repeat(64)}});
    let confirmation = serde_json::to_vec(&confirmation).unwrap();
    fixture
        .handler
        .ingest_grant_revoke_confirmation(MODULE, &confirmation)
        .await
        .unwrap();
    fixture.handler.set_permissions_runtime(service(vec![]));
    let kept = page().await;
    assert_eq!(kept["revoke"]["scope"], "all_computers");
    assert!(kept["revoke"].get("failed").is_none(), "{kept}");
}

/// The same removal went out a second time, under an id of its own: a guard may
/// repeat its first answer for one that it knows.
fn asked_anew(fixture: &DurableFixture, first: &cingulate_store::GrantRevoke) {
    let sent = fixture.publisher.calls.lock().unwrap().clone();
    assert_eq!(sent.len(), 2);
    assert_ne!(sent[1].revoke_id, first.revoke_id);
    let mut second = sent[1].clone();
    second.revoke_id.clone_from(&first.revoke_id);
    assert_eq!(&second, first);
}

#[tokio::test(start_paused = true)]
async fn a_removal_everywhere_that_failed_can_be_asked_for_again() {
    for back in [false, true] {
        let fixture = kept_all_computers_fixture("failed").await;
        if back {
            // The guard was restored from a backup and has the permission again.
            let row = fleet_row("shared-kept-all", "sharedkeptall", 20);
            let statuses = new_statuses();
            let restored = runtime(vec![row], true, true, true, Bus::Listed, &statuses);
            fixture.handler.set_permissions_runtime(restored);
        }
        let listed = list(&fixture.handler, json!({})).await;
        let row = find_row(&module_entry(&listed, MODULE)["grants"], "shared-kept-all").clone();
        assert_accepted_as_pending(&revoke_all_of_row(&fixture, &row, true).await);
        let sent = fixture.publisher.calls.lock().unwrap().clone();
        assert_eq!(sent.len(), if back { 2 } else { 1 }, "back: {back}");
        if let [first, second] = &sent[..] {
            assert_ne!(first.revoke_id, second.revoke_id);
            assert_eq!(first.fleet, second.fleet);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_kept_row_with_a_replacement_does_not_offer_removal_everywhere() {
    // A grant under another id is no replacement, although it has the same row key: the
    // key names no action, so a plugin and a single tool of it can share one.
    for (listed_id, replaced) in [("shared", true), ("another-id", false)] {
        let statuses = new_statuses();
        let old = fleet_row("shared", "shared", 80);
        let old = runtime(vec![old], true, true, true, Bus::Listed, &statuses);
        let fixture = open_fixture(old).await;
        let request = json!({"module":MODULE,"id":"shared"});
        confirmed_phone_revoke(&fixture.handler, request)
            .await
            .unwrap();
        let new = fleet_row(listed_id, "shared", 81);
        let new = runtime(vec![new], true, true, true, Bus::Listed, &statuses);
        fixture.handler.set_permissions_runtime(new);

        let listed = list(&fixture.handler, json!({})).await;
        let rows = module_entry(&listed, MODULE)["grants"].as_array().unwrap();
        assert_eq!(rows.len(), 2, "{listed}");
        for row in rows {
            let kept = row.get("revoke").is_some();
            let offered = !(kept && replaced);
            assert_eq!(marker_present(row), offered, "{row}");
            let reply = revoke_all_of_row(&fixture, row, offered).await.unwrap();
            let expected = if offered { "pending" } else { "refused" };
            assert_eq!(reply["results"][0]["outcome"], expected, "{reply}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_kept_row_leaves_the_page_when_its_permission_ends() {
    // PEER never reports anything, so nothing else would ever settle the row.
    for scope in ["this_computer", "all_computers"] {
        let statuses = new_statuses();
        let mut limited = fleet_row("shared", "shared", 90);
        limited["expires_at_ms"] = json!(NOW_MS + 1_000);
        let listed = runtime(vec![limited], true, true, true, Bus::Listed, &statuses);
        let fixture = open_fixture(listed).await;
        let request = json!({"scope":scope,"targets":[{"module":MODULE,"id":"shared",
            "grant_id":format!("{:032x}", 90)}]});
        confirmed_phone_revoke(&fixture.handler, request)
            .await
            .unwrap();
        let empty = runtime(vec![], true, true, true, Bus::Listed, &statuses);
        fixture.handler.set_permissions_runtime(empty);

        for (now, rows) in [(NOW_MS + 999, 1), (NOW_MS + 1_000, 0)] {
            fixture.set_now(now);
            let listed = list(&fixture.handler, json!({})).await;
            let grants = module_entry(&listed, MODULE)["grants"].as_array().unwrap();
            assert_eq!(grants.len(), rows, "{scope} at {now}: {listed}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_computer_that_left_keeps_a_removed_row_for_30_days_only() {
    const DAY_MS: i64 = 86_400_000;
    let left = json!({"machine_id":PEER,"state":"unverifiable","reason":"not_paired"});
    let silent = json!({"machine_id":PEER,"state":"unconfirmed"});
    let unknown_key = json!({"machine_id":PEER,"state":"unverifiable","reason":"key_unknown"});
    for (peer, after_30_days) in [(left, 0), (silent, 1), (unknown_key, 1)] {
        let statuses = new_statuses();
        let shared = fleet_row("shared", "shared", 95);
        let grant = (format!("{:032x}", 95), format!("{:064x}", 1_095));
        statuses.lock().unwrap().insert(grant, vec![peer.clone()]);
        let listed = runtime(vec![shared], true, true, true, Bus::Listed, &statuses);
        let fixture = open_fixture(listed).await;
        let request = json!({"scope":"this_computer","targets":[{"module":MODULE,"id":"shared",
            "grant_id":format!("{:032x}", 95)}]});
        confirmed_phone_revoke(&fixture.handler, request)
            .await
            .unwrap();
        let empty = runtime(vec![], true, true, true, Bus::Listed, &statuses);
        fixture.handler.set_permissions_runtime(empty);

        for (now, rows) in [
            (NOW_MS + 30 * DAY_MS - 1, 1),
            (NOW_MS + 30 * DAY_MS, after_30_days),
        ] {
            fixture.set_now(now);
            let listed = list(&fixture.handler, json!({})).await;
            let grants = module_entry(&listed, MODULE)["grants"].as_array().unwrap();
            assert_eq!(grants.len(), rows, "{peer} at {now}: {listed}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_partial_list_does_not_prove_a_removal() {
    for scope in ["this_computer", "all_computers"] {
        let statuses = new_statuses();
        let row = fleet_row("shared", "shared", 100);
        let grant = (format!("{:032x}", 100), format!("{:064x}", 1_100));
        // The other computer no longer has it, so only this one is left.
        let elsewhere = json!({"machine_id":PEER,"state":"removed"});
        statuses.lock().unwrap().insert(grant, vec![elsewhere]);
        let page = |rows, ready| runtime(rows, true, true, ready, Bus::Listed, &statuses);
        let fixture = open_fixture(page(vec![row.clone()], true)).await;
        list(&fixture.handler, json!({})).await;
        // The guard is stopped when the person removes the permission.
        fixture
            .handler
            .set_permissions_runtime(page(vec![row.clone()], false));
        let request = json!({"scope":scope,"targets":[{"module":MODULE,"id":"shared",
            "grant_id":row["fleet"]["grant_id"]}]});
        let reply = confirmed_phone_revoke(&fixture.handler, request).await;
        assert_eq!(reply.unwrap()["results"][0]["outcome"], "pending");

        // It starts again and can't read this permission.
        let mut partial = guard(vec![], true, true, true);
        partial.list = served_permissions::Answer::Reply(json!({"grants":[],"incomplete":true}));
        let mut inner = Runtime::new(vec![partial, catalog_module("ckbus", None)]);
        inner.catalog_complete = Some(true);
        fixture
            .handler
            .set_permissions_runtime(Arc::new(TestRuntime {
                inner,
                statuses: statuses.clone(),
            }));
        let listed = list(&fixture.handler, json!({})).await;
        let kept = find_row(&module_entry(&listed, MODULE)["grants"], "shared");
        assert_eq!(kept["revoke"]["scope"], scope);
        assert_eq!(kept["revoke_pending"], json!({"requested_at_ms":NOW_MS}));

        // The confirmation proves the removal; the list still doesn't.
        let event = fixture.publisher.calls.lock().unwrap()[0].clone();
        let confirmation = json!({"revoke_id":event.revoke_id,"grant_id":"shared",
            "outcome":"revoked","applied_at_ms":NOW_MS});
        let confirmation = serde_json::to_vec(&confirmation).unwrap();
        fixture
            .handler
            .ingest_grant_revoke_confirmation(MODULE, &confirmation)
            .await
            .unwrap();
        let listed = list(&fixture.handler, json!({})).await;
        let kept = find_row(&module_entry(&listed, MODULE)["grants"], "shared");
        assert!(kept.get("revoke_pending").is_none(), "{kept}");
    }
}
