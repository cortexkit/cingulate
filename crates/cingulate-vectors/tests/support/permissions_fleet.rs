use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use cingulate_grant::Holder;
use ck_cingulate::{Handler, PermissionsCallError, PermissionsCatalog, PermissionsRuntime, Stamp};
use cortexkit_fleet_records::Record;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::test_support::{OperatorAnswer, OperatorRefusal};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    Principal,
};

use super::served_permissions::{self as permissions, DurableFixture, Provider, Runtime, NOW_MS};

#[path = "grant_card_input.rs"]
mod grant_card_input;

const LOCAL: &str = "0000000000000000000000000000000a";
const PEER: &str = "0000000000000000000000000000000b";
const OTHER: &str = "0000000000000000000000000000000c";
const DAY_MS: i64 = 24 * 60 * 60 * 1_000;
const KEY: &str = "computer|connection:example|*";
const LIST: &str = "permissions.list_all";
const REVOKE: &str = "permissions.revoke";
const STATUS: &str = "callosum.fleet_record_status";
const FIXTURE: &[u8] =
    include_bytes!("../../../ck-cingulate/tests/fixtures/fleet-record-status-v1/cases.json");
const FIXTURE_V1_1: &[u8] =
    include_bytes!("../../../ck-cingulate/tests/fixtures/fleet-record-status-v1.1/cases.json");

struct FleetRuntime {
    catalog: Runtime,
    rows: Mutex<Vec<Value>>,
    replace_after_list: Mutex<Option<Value>>,
    status: Mutex<Option<Vec<Value>>>,
    computers_read: Mutex<Value>,
    calls: Mutex<Vec<(String, Value)>>,
}

impl FleetRuntime {
    fn new(rows: Vec<Value>, status: Option<Vec<Value>>, capable: bool) -> Arc<Self> {
        let mut provider = Provider::new("plexus", json!([])).durable();
        if capable {
            provider.capabilities.push("grant-revoke-fleet/v1".into());
        }
        Arc::new(Self {
            catalog: Runtime::new(vec![provider]),
            rows: Mutex::new(rows),
            replace_after_list: Mutex::new(None),
            status: Mutex::new(status),
            computers_read: Mutex::new(json!({
                "self":{"machine_id":LOCAL,"fingerprint":LOCAL,"name":"My Computer"},
                "computers":[{"machine_id":PEER,"fingerprint":PEER,"name":"Juniper"}]
            })),
            calls: Mutex::new(Vec::new()),
        })
    }
}

#[async_trait]
impl PermissionsRuntime for FleetRuntime {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        self.catalog.catalog().await
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        self.calls
            .lock()
            .unwrap()
            .push((method.into(), params.clone()));
        match (module, method) {
            ("plexus", "permissions.list") => {
                let mut rows = self.rows.lock().unwrap();
                let reply = json!({"grants":rows.iter().filter(|row| params.get("agent_id").is_none_or(|agent| &row["agent_id"] == agent)).collect::<Vec<_>>()});
                if let Some(replacement) = self.replace_after_list.lock().unwrap().take() {
                    *rows = vec![replacement];
                }
                Ok(reply)
            }
            ("plexus", REVOKE) => {
                assert_eq!(params, json!({"id":"provider-row"}));
                self.rows.lock().unwrap().clear();
                Ok(json!({"outcome":"revoked"}))
            }
            ("callosum", STATUS) => {
                let records = params["records"].as_array().unwrap();
                assert!(records.len() <= 64);
                let status = self.status.lock().unwrap();
                let status = status.as_ref().ok_or(PermissionsCallError::Unreachable)?;
                Ok(json!({"records":records.iter().map(|reference| {
                    status.iter().find(|row| row["id"] == reference["id"] && row["digest"] == reference["digest"])
                        .cloned().unwrap_or_else(|| json!({"id":reference["id"],"digest":reference["digest"],"known":false}))
                }).collect::<Vec<_>>()}))
            }
            ("callosum", "callosum.computers_read") => {
                Ok(self.computers_read.lock().unwrap().clone())
            }
            _ => panic!("unexpected call {module} {method}"),
        }
    }
}

fn provider_row(record: &Value, computers: &[&str]) -> Value {
    let mut row = permissions::row("plexus", "provider-row", "agent-alf");
    row["fleet"] = json!({"grant_id":record["id"],"record_digest":record["digest"],"row_key":KEY,"computers":computers});
    row
}

fn fixture() -> BTreeMap<String, Value> {
    fixture_from(FIXTURE)
}

fn fixture_from(bytes: &[u8]) -> BTreeMap<String, Value> {
    let fixture: Value = serde_json::from_slice(bytes).unwrap();
    fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|case| {
            Some((
                case["name"].as_str()?.to_owned(),
                case["reply"]["records"].as_array()?.first()?.clone(),
            ))
        })
        .collect()
}

async fn list(handler: &Handler, request: Value) -> Value {
    permissions::call(handler, &permissions::phone(), LIST, request)
        .await
        .unwrap()
}

fn vector(method: &str, request: Value, reply: Value) -> Value {
    let stamp = permissions::phone();
    json!({"tag":"permissions-fleet-v1","method":method,"now_ms":NOW_MS,"request":request,
        "route":{"principal":stamp.principal,"operator_surface":stamp.operator_surface,"sim_surface":stamp.sim_surface},
        "reply":reply})
}

fn grant(reply: &Value) -> &Value {
    &reply["modules"][0]["grants"][0]
}

fn target(id: &Value) -> Value {
    json!({"module":"plexus","id":"provider-row","row_key":KEY,"grant_id":id})
}

fn scoped(scope: &str, targets: Vec<Value>) -> Value {
    json!({"scope":scope,"targets":targets})
}

fn persist_removal_record(fixture: &DurableFixture, event_id: &str, removal: &Value) -> Value {
    // Stand in for a bus confirmation already ingested by Cingulate.
    let record = json!({"id":removal["id"],"digest":removal["digest"]});
    assert_eq!(
        fixture
            .sql()
            .execute(
                "UPDATE fleet_revoke_rows SET record_id=?2,record_digest=?3 WHERE revoke_id=?1",
                (
                    event_id,
                    record["id"].as_str().unwrap(),
                    record["digest"].as_str().unwrap(),
                ),
            )
            .unwrap(),
        1
    );
    record
}

fn apply_removal(removal: &mut Value) {
    removal["targets"] = json!([
        {"machine_id":LOCAL,"state":"applied","result_at_ms":NOW_MS - 2,"revision":1},
        {"machine_id":PEER,"state":"applied","result_at_ms":NOW_MS - 1,"revision":2}
    ]);
}

fn kept_count(fixture: &DurableFixture) -> i64 {
    fixture
        .sql()
        .query_row("SELECT count(*) FROM fleet_revoke_rows", [], |row| {
            row.get(0)
        })
        .unwrap()
}

pub async fn list_cases() -> Vec<(&'static str, Value)> {
    let fixture = fixture();
    let mut cases = Vec::new();
    for (name, sample) in [
        ("served-list-unknown", "unknown"),
        ("served-list-pending", "pending"),
        ("served-list-queued", "queued_answer"),
        ("served-list-applied", "verified_applied"),
        ("served-list-unconfirmed", "unconfirmed"),
        ("served-list-not-paired", "unverifiable_not_paired"),
        ("served-list-key-unknown", "unverifiable_key_unknown"),
        ("served-list-waiting-signer", "waiting_signer_unknown"),
        ("served-list-waiting-guard", "waiting_guard_unavailable"),
        ("served-list-refused", "verified_refused"),
        ("served-list-superseded", "verified_superseded"),
        ("served-list-removed", "verified_removed"),
        ("served-list-mixed-membership", "fleet_fresh_member_view"),
    ] {
        let status = &fixture[sample];
        let targets = status["targets"].as_array().cloned().unwrap_or_default();
        let mut computers = targets
            .iter()
            .map(|target| target["machine_id"].as_str().unwrap())
            .collect::<Vec<_>>();
        if computers.is_empty() {
            computers.push(PEER);
        }
        computers.sort_unstable();
        let runtime = FleetRuntime::new(
            vec![provider_row(status, &computers)],
            Some(vec![status.clone()]),
            true,
        );
        let fixture = DurableFixture::open_with_machine(runtime.clone(), false, Some(LOCAL)).await;
        let reply = list(&fixture.handler, json!({})).await;
        assert_eq!(reply["fleet_status_read_at_ms"], NOW_MS);
        for expected in &targets {
            let actual = grant(&reply)["fleet"]["computers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["machine_id"] == expected["machine_id"])
                .unwrap();
            for key in ["state", "reason", "revision", "result_at_ms"] {
                assert_eq!(actual[key], expected[key], "{sample} {key}");
            }
        }
        cases.push((name, vector(LIST, json!({}), reply)));
    }

    let published = fixture_from(FIXTURE_V1_1);
    for sequence in [
        &[
            (
                "local_applied_revision_1",
                "applied",
                Some(1),
                Some(1_700_000_000_012_i64),
                Some("served-list-local-published"),
            ),
            (
                "local_refused_replaces_applied",
                "refused",
                Some(2),
                Some(1_700_000_000_012),
                Some("served-list-local-revision-replaced"),
            ),
        ][..],
        &[
            (
                "local_revoke_pending_after_publication",
                "pending",
                None,
                None,
                None,
            ),
            ("local_revoke_answer_queued", "queued", None, None, None),
            (
                "local_revoke_removed_revision_1",
                "removed",
                Some(1),
                Some(1_700_000_000_012),
                None,
            ),
        ][..],
    ] {
        let first = &published[sequence[0].0];
        let runtime = FleetRuntime::new(vec![provider_row(first, &[LOCAL])], None, true);
        let store = DurableFixture::open_with_machine(runtime.clone(), false, Some(LOCAL)).await;
        for &(sample, state, revision, result_at_ms, served_name) in sequence {
            let status = &published[sample];
            assert_eq!(status["id"], first["id"], "{sample}");
            assert_eq!(status["digest"], first["digest"], "{sample}");
            let expected = &status["targets"][0];
            assert_eq!(expected["machine_id"], LOCAL, "{sample}");
            assert_eq!(expected["state"], state, "{sample}");
            assert_eq!(expected["revision"], json!(revision), "{sample}");
            assert_eq!(expected["result_at_ms"], json!(result_at_ms), "{sample}");
            *runtime.status.lock().unwrap() = Some(vec![status.clone()]);
            let reply = list(&store.handler, json!({})).await;
            let actual = &grant(&reply)["fleet"]["computers"][0];
            assert_eq!(actual["machine_id"], LOCAL, "{sample}");
            for key in ["state", "revision", "result_at_ms"] {
                assert_eq!(actual[key], expected[key], "{sample} {key}");
            }
            assert_eq!(actual["this_computer"], true, "{sample}");
            if let Some(name) = served_name {
                cases.push((name, vector(LIST, json!({}), reply)));
            }
        }
    }

    let mut mixed = fixture["verified_applied"].clone();
    let mut refused = fixture["verified_refused"]["targets"][1].clone();
    refused["machine_id"] = json!(LOCAL);
    mixed["targets"][0] = refused;
    mixed["targets"]
        .as_array_mut()
        .unwrap()
        .push(json!({"machine_id":OTHER,"state":"unconfirmed"}));
    let runtime = FleetRuntime::new(
        vec![provider_row(&mixed, &[LOCAL, PEER, OTHER])],
        Some(vec![mixed]),
        true,
    );
    let fixture = DurableFixture::open_with_machine(runtime.clone(), false, Some(LOCAL)).await;
    let initial = list(&fixture.handler, json!({})).await;
    let computers = &grant(&initial)["fleet"]["computers"];
    assert_eq!(computers[0]["state"], "refused");
    assert_eq!(computers[0]["this_computer"], true);
    assert_eq!(computers[1]["state"], "applied");
    assert!(computers[1].get("this_computer").is_none());
    assert_eq!(computers[2]["state"], "unconfirmed");
    cases.push((
        "served-list-mixed-outcomes",
        vector(LIST, json!({}), initial.clone()),
    ));

    let request = json!({"since_version":initial["version"]});
    assert_eq!(
        list(&fixture.handler, request.clone()).await["unchanged"],
        true
    );
    runtime.computers_read.lock().unwrap()["computers"][0]["name"] = json!("Cedar");
    let renamed = list(&fixture.handler, request.clone()).await;
    assert_ne!(renamed["version"], initial["version"]);
    assert_eq!(grant(&renamed)["fleet"]["computers"][1]["name"], "Cedar");
    cases.push((
        "served-list-name-change",
        vector(LIST, request, renamed.clone()),
    ));

    let status = runtime.status.lock().unwrap().take();
    let request = json!({"since_version":renamed["version"]});
    let failed = list(&fixture.handler, request.clone()).await;
    assert_eq!(grant(&failed)["fleet_status_unavailable"], true);
    assert_eq!(grant(&failed)["fleet"]["computers"][0]["state"], "applied");
    assert_eq!(
        grant(&failed)["fleet"]["computers"][1]["state"],
        "unconfirmed"
    );
    cases.push((
        "served-list-status-unavailable",
        vector(LIST, request, failed.clone()),
    ));

    // The other computer leaves the account before the removal reached it.
    *runtime.status.lock().unwrap() = status;
    runtime.computers_read.lock().unwrap()["computers"] = json!([]);
    let request = json!({"since_version":failed["version"]});
    let gone = list(&fixture.handler, request.clone()).await;
    let computer = &grant(&gone)["fleet"]["computers"][1];
    assert_eq!(computer["name"], "Cedar");
    assert_eq!(computer["name_source"], "last_known");
    cases.push(("served-list-computer-gone", vector(LIST, request, gone)));
    cases
}

pub async fn revoke_cases() -> Vec<(&'static str, Value)> {
    let carrier = fixture();
    let grant_status = &carrier["verified_applied"];
    let fleet_row = provider_row(grant_status, &[LOCAL, PEER]);
    let reviewed = target(&grant_status["id"]);
    let local = scoped("this_computer", vec![reviewed.clone()]);
    let all = scoped("all_computers", vec![reviewed.clone()]);
    let runtime = FleetRuntime::new(
        vec![fleet_row.clone()],
        Some(vec![grant_status.clone()]),
        true,
    );
    let fixture = DurableFixture::open_with_machine(runtime.clone(), false, Some(LOCAL)).await;
    let mut cases = Vec::new();

    // Both rows are checked before the daemon is asked, and neither is acted on
    // when the second target omits the fleet identity.
    let mut missing = reviewed.clone();
    missing.as_object_mut().unwrap().remove("grant_id");
    let request = scoped("this_computer", vec![reviewed.clone(), missing]);
    let refused = permissions::routed_revoke(
        &fixture.handler,
        permissions::phone_bind(),
        request.clone(),
        None,
    )
    .await
    .unwrap();
    let results = refused["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    assert!(results
        .iter()
        .all(|result| result["code"] == "grant_id_required"));
    assert!(fixture.publisher.calls.lock().unwrap().is_empty());
    assert!(runtime
        .calls
        .lock()
        .unwrap()
        .iter()
        .all(|(method, _)| method != REVOKE));
    cases.push((
        "served-revoke-grant-id-required",
        vector(REVOKE, request, refused),
    ));

    let removed = permissions::confirmed_phone_revoke(&fixture.handler, local.clone())
        .await
        .unwrap();
    assert_eq!(removed["results"][0]["outcome"], "revoked");
    let local_message = serde_json::to_value(&fixture.publisher.calls.lock().unwrap()[0]).unwrap();
    assert!(local_message.get("fleet").is_none());
    let mut local_vector = vector(REVOKE, local, removed);
    local_vector["durable_event"] = local_message;
    cases.push(("served-revoke-this-computer", local_vector));

    let kept = list(&fixture.handler, json!({})).await;
    assert_eq!(grant(&kept)["revoke"], json!({"scope":"this_computer"}));
    assert_eq!(grant(&kept)["fleet"]["computers"][1]["state"], "applied");
    cases.push((
        "served-list-kept-local-removal",
        vector(LIST, json!({}), kept),
    ));
    let other_agent = list(&fixture.handler, json!({"agent_id":"not-agent-alf"})).await;
    assert_eq!(other_agent["modules"][0]["grants"], json!([]));

    let accepted = permissions::confirmed_phone_revoke(&fixture.handler, all.clone())
        .await
        .unwrap();
    assert_eq!(accepted["results"][0]["outcome"], "pending");
    let event = {
        let calls = fixture.publisher.calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_ne!(calls[1].revoke_id, calls[0].revoke_id);
        calls[1].clone()
    };
    let mut all_vector = vector(REVOKE, all.clone(), accepted);
    let event_body = serde_json::to_value(&event).unwrap();
    assert_eq!(event_body["grant_id"], "provider-row");
    assert_eq!(
        event_body["fleet"],
        json!({"scope":"all_computers","grant_id":grant_status["id"],"row_key":KEY})
    );
    all_vector["durable_event"] = event_body;
    cases.push(("served-revoke-all-computers", all_vector));
    assert_eq!(
        runtime
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(method, _)| method == REVOKE)
            .count(),
        1
    );

    let kept = list(&fixture.handler, json!({})).await;
    assert_eq!(
        grant(&kept)["revoke"]["computers"][1]["state"],
        "unconfirmed"
    );
    assert!(grant(&kept)["revoke"].get("record").is_none());
    cases.push((
        "served-list-kept-awaiting-removal-record",
        vector(LIST, json!({}), kept),
    ));

    let mut removal = carrier["queued_revoke"].clone();
    let record = persist_removal_record(&fixture, &event.revoke_id, &removal);
    removal["targets"]
        .as_array_mut()
        .unwrap()
        .push(json!({"machine_id":PEER,"state":"unconfirmed"}));
    *runtime.status.lock().unwrap() = Some(vec![grant_status.clone(), removal.clone()]);
    let kept = list(&fixture.handler, json!({})).await;
    assert_eq!(grant(&kept)["revoke"]["record"], record);
    assert!(grant(&kept)["revoke"].get("complete").is_none());
    assert_eq!(grant(&kept)["revoke"]["computers"][0]["state"], "queued");
    assert_eq!(
        grant(&kept)["revoke"]["computers"][1]["state"],
        "unconfirmed"
    );
    assert_eq!(grant(&kept)["fleet"]["computers"][1]["state"], "applied");
    assert!(runtime
        .calls
        .lock()
        .unwrap()
        .iter()
        .any(|(method, args)| method == STATUS && args["records"].as_array().unwrap().len() == 2));
    cases.push((
        "served-list-kept-removal-in-progress",
        vector(LIST, json!({}), kept.clone()),
    ));

    apply_removal(&mut removal);
    *runtime.status.lock().unwrap() = Some(vec![grant_status.clone(), removal]);
    let request = json!({"since_version":kept["version"]});
    let finished = list(&fixture.handler, request.clone()).await;
    assert_ne!(finished["version"], kept["version"]);
    let revoke = &grant(&finished)["revoke"];
    assert_eq!(revoke["complete"], true, "every removal target applied");
    assert_eq!(revoke["computers"][0]["state"], "applied");
    assert_eq!(revoke["computers"][0]["result_at_ms"], NOW_MS - 2);
    assert_eq!(revoke["computers"][0]["this_computer"], true);
    assert_eq!(revoke["computers"][1]["state"], "applied");
    assert_eq!(revoke["computers"][1]["result_at_ms"], NOW_MS - 1);
    assert!(revoke["computers"][1].get("this_computer").is_none());
    assert_eq!(
        fixture
            .sql()
            .query_row("SELECT completed_at_ms FROM fleet_revoke_rows", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
        NOW_MS
    );
    cases.push((
        "served-list-removal-applied",
        vector(LIST, request, finished.clone()),
    ));

    fixture.set_now(NOW_MS + DAY_MS - 1);
    *runtime.status.lock().unwrap() = None;
    let before_expiry = list(&fixture.handler, json!({})).await;
    assert_eq!(grant(&before_expiry)["revoke"], *revoke);
    assert_eq!(grant(&before_expiry)["fleet_status_unavailable"], true);

    let past_window = NOW_MS + DAY_MS + 1;
    fixture.set_now(past_window);
    let request = json!({"since_version":finished["version"]});
    let expired = list(&fixture.handler, request.clone()).await;
    assert_eq!(expired["modules"][0]["grants"], json!([]));
    assert_eq!(kept_count(&fixture), 0);
    let mut case = vector(LIST, request, expired);
    case["now_ms"] = json!(past_window);
    cases.push(("served-list-removal-retention-expired", case));

    for (name, capable, row, request, expected) in [
        (
            "served-revoke-scope-unsupported",
            false,
            fleet_row,
            all,
            "scope_unsupported",
        ),
        (
            "served-revoke-row-changed",
            true,
            provider_row(&carrier["unconfirmed"], &[LOCAL, PEER]),
            scoped("this_computer", vec![reviewed]),
            "row_changed",
        ),
    ] {
        let runtime = FleetRuntime::new(vec![row.clone()], Some(vec![]), capable);
        let fixture = DurableFixture::open(runtime.clone(), false).await;
        let reply = permissions::routed_revoke(
            &fixture.handler,
            permissions::phone_bind(),
            request.clone(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(reply["results"][0]["code"], expected);
        assert!(fixture.publisher.calls.lock().unwrap().is_empty());
        assert!(runtime
            .calls
            .lock()
            .unwrap()
            .iter()
            .all(|(method, _)| method != REVOKE));
        let mut case = vector(REVOKE, request, reply);
        case["provider_row"] = row;
        cases.push((name, case));
    }

    let runtime = FleetRuntime::new(
        vec![permissions::row("plexus", "provider-row", "agent-alf")],
        None,
        true,
    );
    let fixture = DurableFixture::open(runtime.clone(), false).await;
    let request = json!({"module":"plexus","id":"provider-row"});
    for (name, params, expected) in [
        (
            "served-revoke-single-target-confirmation-declined",
            request.clone(),
            json!({"outcome":"refused","code":"operator_confirmation_declined"}),
        ),
        (
            "served-revoke-targets-confirmation-declined",
            scoped("this_computer", vec![request.clone()]),
            json!({"results":[{"module":"plexus","id":"provider-row",
                "outcome":"refused","code":"operator_confirmation_declined"}]}),
        ),
    ] {
        let reply = permissions::routed_revoke(
            &fixture.handler,
            permissions::phone_bind(),
            params.clone(),
            Some(OperatorAnswer::Refused {
                refusal: OperatorRefusal::Declined,
                reason: "operator declined".into(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(reply, expected);
        assert!(fixture.publisher.calls.lock().unwrap().is_empty());
        assert!(runtime
            .calls
            .lock()
            .unwrap()
            .iter()
            .all(|(method, _)| method != REVOKE));
        assert_eq!(
            fixture
                .sql()
                .query_row("SELECT count(*) FROM grant_revokes", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        cases.push((name, vector(REVOKE, params, reply)));
    }

    let reply = permissions::confirmed_phone_revoke(&fixture.handler, request.clone())
        .await
        .unwrap();
    assert_eq!(reply, json!({"outcome":"revoked"}));
    assert!(runtime.rows.lock().unwrap().is_empty());
    let published = fixture.publisher.calls.lock().unwrap();
    assert_eq!(published.len(), 1);
    assert!(serde_json::to_value(&published[0])
        .unwrap()
        .get("fleet")
        .is_none());
    cases.push((
        "served-revoke-legacy-single-target",
        vector(REVOKE, request, reply),
    ));
    cases
}

pub async fn approved_grant_list_case() -> Value {
    let (record, payload) = grant_card_input::approved_statement();
    let local = record.issuer.clone();
    let record_id = record.id.clone();
    let record_bytes = Record::Grant(record).canonical_bytes().unwrap();
    let record_digest = format!("{:x}", Sha256::digest(record_bytes));
    let row = &payload.rows()[0];
    let Holder::Agent {
        agent_id,
        workers: None,
    } = row.holder()
    else {
        panic!("the approved grant fixture must have an agent holder");
    };
    let approved_at = grant_card_input::NOW;
    let provider_row = json!({
        "id":"provider-row", "module":payload.issuer(), "agent_id":agent_id,
        "holder":row.holder(), "subject_label":row.subject().id,
        "scope":"connection", "scope_label":row.actions()[0].label,
        "granted_at_ms":approved_at, "source":"person",
        "fleet":{
            "grant_id":record_id, "record_digest":record_digest,
            "row_key":row.row_key(), "computers":payload.computers()
        }
    });
    let targets: Vec<_> = payload
        .computers()
        .iter()
        .enumerate()
        .map(|(i, machine_id)| {
            json!({
                "machine_id":machine_id, "state":"applied", "revision":1,
                "result_at_ms":approved_at + 100 * (i as u64 + 1)
            })
        })
        .collect();
    let runtime = FleetRuntime::new(
        vec![provider_row.clone()],
        Some(vec![
            json!({"id":record_id,"digest":record_digest,"known":true,"targets":targets}),
        ]),
        true,
    );
    *runtime.computers_read.lock().unwrap() = grant_card_input::computers_read()["reply"].clone();
    let fixture = DurableFixture::open_with_machine(runtime.clone(), false, Some(&local)).await;
    let now = approved_at + 1_000;
    fixture.set_now(now as i64);
    let reply = list(&fixture.handler, json!({})).await;
    assert!(runtime
        .calls
        .lock()
        .unwrap()
        .iter()
        .any(|(method, params)| {
            method == STATUS
                && *params == json!({"records":[{"id":record_id,"digest":record_digest}]})
        }));
    let computers = grant(&reply)["fleet"]["computers"].as_array().unwrap();
    assert_eq!(computers.len(), targets.len());
    for (computer, target) in computers.iter().zip(&targets) {
        for key in ["machine_id", "state", "revision", "result_at_ms"] {
            assert_eq!(computer[key], target[key]);
        }
    }
    let mut case = vector(LIST, json!({}), reply);
    case["now_ms"] = json!(now);
    case["provider_row"] = provider_row;
    case
}

pub async fn served_cases() -> Vec<(&'static str, Value)> {
    let mut cases = list_cases().await;
    cases.push((
        "served-list-approved-grant-card",
        approved_grant_list_case().await,
    ));
    cases.extend(revoke_cases().await);
    cases.extend(kept_removal_cases().await);
    cases
}

async fn kept_removal_cases() -> Vec<(&'static str, Value)> {
    const MAPLE: &str = "0000000000000000000000000000000d";
    const ALDER: &str = "0000000000000000000000000000000e";

    #[derive(PartialEq, Eq)]
    enum Kept {
        Unconfirmed,
        Complete,
        Failed(&'static str),
    }

    macro_rules! names {
        ($scenario:literal) => {
            [
                concat!("served-list-kept-", $scenario, "-local-desktop"),
                concat!("served-list-kept-", $scenario, "-paired-desktop"),
                concat!("served-list-kept-", $scenario, "-paired-phone"),
            ]
        };
    }
    let local_desktop = permissions::bind(Principal::Direct, "local-desktop").with_peer(
        RouteBindPeer::new().with_operator_app(Some(OperatorApp::new("alfonso-desktop", 5))),
    );
    let routes = [
        Stamp::from_bind(&local_desktop),
        permissions::bound("callosum", "fed-app:fedcba9876543210fedcba9876543210"),
        permissions::phone(),
    ];
    let carrier = fixture();
    let mut removal = carrier["queued_revoke"].clone();
    apply_removal(&mut removal);
    let error = json!({"code":"signer_refused"});
    let record = json!({"id":removal["id"],"digest":removal["digest"]});
    let failed = json!({"fleet_error":error});
    let failed_not_found = json!({"outcome":"not_found","fleet_error":error});
    let recorded = json!({"fleet_revoke":record});
    let both = json!({"fleet_error":error,"fleet_revoke":record});
    let scenarios = [
        (names!("pending"), vec![], false, Kept::Unconfirmed),
        (names!("complete"), vec![&recorded], false, Kept::Complete),
        (
            names!("failed"),
            vec![&failed],
            false,
            Kept::Failed("signer_refused"),
        ),
        (
            names!("failed-not-found"),
            vec![&failed_not_found],
            false,
            Kept::Failed("signer_refused"),
        ),
        (
            names!("failed-mixed"),
            vec![&failed],
            true,
            Kept::Failed("signer_refused"),
        ),
        (
            names!("malformed-confirmation"),
            vec![&both],
            false,
            Kept::Failed("no_removal_record"),
        ),
        (
            names!("error-then-record"),
            vec![&failed, &recorded],
            false,
            Kept::Complete,
        ),
        (
            names!("record-then-error"),
            vec![&recorded, &failed],
            false,
            Kept::Complete,
        ),
    ];
    let mut cases = Vec::new();
    for (names, bodies, mixed, expected) in scenarios {
        let mut grant_status = carrier["verified_applied"].clone();
        let mut computers = vec![LOCAL, PEER];
        if mixed {
            computers.extend([OTHER, MAPLE, ALDER]);
            grant_status["targets"] = json!([
                {"machine_id":LOCAL,"state":"removed","result_at_ms":NOW_MS - 4,"revision":1},
                {"machine_id":PEER,"state":"expired","result_at_ms":NOW_MS - 3,"revision":2},
                {"machine_id":OTHER,"state":"superseded","result_at_ms":NOW_MS - 2,"revision":3},
                {"machine_id":MAPLE,"state":"applied","result_at_ms":NOW_MS - 1,"revision":4}
            ]);
        }
        let runtime = FleetRuntime::new(
            vec![provider_row(&grant_status, &computers)],
            Some(vec![grant_status.clone(), removal.clone()]),
            true,
        );
        *runtime.computers_read.lock().unwrap() = json!({
            "self":{"machine_id":LOCAL,"fingerprint":LOCAL,"name":"Cedar"},
            "computers":[
                {"machine_id":PEER,"fingerprint":PEER,"name":"Juniper"},
                {"machine_id":OTHER,"fingerprint":OTHER,"name":"Birch"},
                {"machine_id":MAPLE,"fingerprint":MAPLE,"name":"Maple"},
                {"machine_id":ALDER,"fingerprint":ALDER,"name":"Alder"}
            ]
        });
        let fixture = DurableFixture::open_with_machine(runtime.clone(), false, Some(LOCAL)).await;
        let request = scoped("all_computers", vec![target(&grant_status["id"])]);
        let accepted = permissions::confirmed_phone_revoke(&fixture.handler, request)
            .await
            .unwrap();
        assert_eq!(accepted["results"][0]["outcome"], "pending");
        let event = serde_json::to_value(&fixture.publisher.calls.lock().unwrap()[0]).unwrap();
        runtime.rows.lock().unwrap().clear();
        let mut confirmations = Vec::new();
        for body in bodies {
            let mut confirmation = json!({
                "revoke_id":event["revoke_id"],"grant_id":event["grant_id"],"outcome":"revoked",
                "applied_at_ms":NOW_MS
            });
            confirmation
                .as_object_mut()
                .unwrap()
                .extend(body.as_object().unwrap().clone());
            fixture
                .handler
                .ingest_grant_revoke_confirmation(
                    "plexus",
                    &serde_json::to_vec(&confirmation).unwrap(),
                )
                .await
                .unwrap();
            confirmations.push(confirmation);
        }
        for (name, stamp) in names.into_iter().zip(&routes) {
            let reply = permissions::call(&fixture.handler, stamp, LIST, json!({}))
                .await
                .unwrap();
            let grant = grant(&reply);
            let revoke = &grant["revoke"];
            assert_eq!(revoke["scope"], "all_computers", "{name}");
            assert_eq!(revoke["computers"][0]["this_computer"], true, "{name}");
            if expected == Kept::Complete {
                assert_eq!(revoke["record"], record, "{name}");
                assert_eq!(revoke["complete"], true, "{name}");
            } else {
                assert!(revoke.get("record").is_none(), "{name}");
                assert!(revoke.get("complete").is_none(), "{name}");
                assert!(
                    revoke["computers"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .all(|c| c["state"] == "unconfirmed"),
                    "{name}"
                );
            }
            if let Kept::Failed(code) = expected {
                assert_eq!(revoke["failed"], json!({"code":code}), "{name}");
            } else {
                assert!(revoke.get("failed").is_none(), "{name}");
            }
            if mixed {
                let states: Vec<_> = grant["fleet"]["computers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|c| c["state"].as_str().unwrap())
                    .collect();
                assert_eq!(
                    states,
                    ["removed", "expired", "superseded", "applied", "unconfirmed"],
                    "{name}"
                );
            }
            cases.push((
                name,
                json!({
                    "tag":"permissions-fleet-v1","method":LIST,"now_ms":NOW_MS,"request":{},
                    "route":{"principal":stamp.principal,"harness":stamp.harness,
                        "operator_surface":stamp.operator_surface,"sim_surface":stamp.sim_surface},
                    "durable_event":event,"confirmations":confirmations,"reply":reply
                }),
            ));
        }
    }
    cases
}

#[allow(dead_code)]
pub async fn assert_batching_and_malformed_rows() {
    let rows = (1..=65).map(|id| {
        let mut row = provider_row(
            &json!({"id":format!("{id:032x}"),"digest":"d".repeat(64)}),
            &[LOCAL],
        );
        row["id"] = json!(format!("row-{id}"));
        row
    });
    let mut invalid = provider_row(&fixture()["pending"], &[LOCAL, LOCAL]);
    invalid["id"] = json!("local-row");
    let runtime = FleetRuntime::new(rows.chain([invalid]).collect(), Some(vec![]), true);
    let fixture = DurableFixture::open(runtime.clone(), false).await;
    let result = list(&fixture.handler, json!({})).await;
    let rows = result["modules"][0]["grants"].as_array().unwrap();
    assert_eq!(rows.len(), 66);
    assert_eq!(rows[65]["id"], "local-row");
    assert!(rows[65].get("fleet").is_none());
    let note = rows[65]["removal_note"].as_str().unwrap();
    assert!(note.starts_with("This may also count on your other computers."));
    assert!(rows[64].get("removal_note").is_none());
    let calls = runtime.calls.lock().unwrap();
    let calls = calls
        .iter()
        .filter(|(method, _)| method == STATUS)
        .map(|(_, params)| params["records"].as_array().unwrap().len())
        .collect::<Vec<_>>();
    assert_eq!(calls, [64, 1]);
}

#[allow(dead_code)]
pub async fn assert_kept_row_module_matches_provider() {
    let carrier = fixture();
    let grant_status = &carrier["verified_applied"];
    let row = provider_row(grant_status, &[LOCAL, PEER]);
    let runtime = FleetRuntime::new(vec![row], Some(vec![grant_status.clone()]), true);
    let fixture = DurableFixture::open_with_machine(runtime.clone(), false, Some(LOCAL)).await;
    let request = scoped("this_computer", vec![target(&grant_status["id"])]);
    let removed = permissions::confirmed_phone_revoke(&fixture.handler, request)
        .await
        .unwrap();
    assert_eq!(removed["results"][0]["outcome"], "revoked");
    assert!(runtime.rows.lock().unwrap().is_empty());
    assert_eq!(kept_count(&fixture), 1);

    for sent in [Some("different-provider"), None] {
        let mut stored: Value = serde_json::from_str(
            &fixture
                .sql()
                .query_row("SELECT row_json FROM fleet_revoke_rows", [], |row| {
                    row.get::<_, String>(0)
                })
                .unwrap(),
        )
        .unwrap();
        match sent {
            Some(module) => stored["module"] = json!(module),
            None => {
                stored.as_object_mut().unwrap().remove("module");
            }
        }
        assert_eq!(
            fixture
                .sql()
                .execute(
                    "UPDATE fleet_revoke_rows SET row_json=?1",
                    [stored.to_string()]
                )
                .unwrap(),
            1
        );

        let reply = list(&fixture.handler, json!({})).await;
        assert_eq!(reply["modules"][0]["module"], "plexus");
        assert_eq!(reply["modules"][0]["grants"].as_array().unwrap().len(), 1);
        assert_eq!(grant(&reply)["id"], "provider-row");
        assert_eq!(grant(&reply)["revoke"]["scope"], "this_computer");
        assert_eq!(grant(&reply)["module"], "plexus", "stored module: {sent:?}");
    }
}

#[allow(dead_code)]
pub async fn assert_replacement_during_confirmation() {
    let fixture = fixture();
    let old = &fixture["verified_applied"];
    let new = &fixture["unconfirmed"];
    let runtime = FleetRuntime::new(vec![provider_row(old, &[LOCAL, PEER])], None, true);
    *runtime.replace_after_list.lock().unwrap() = Some(provider_row(new, &[LOCAL, PEER]));
    let fixture = DurableFixture::open(runtime.clone(), false).await;
    let request = scoped("this_computer", vec![target(&old["id"])]);
    let reply = permissions::confirmed_phone_revoke(&fixture.handler, request)
        .await
        .unwrap();
    assert_eq!(reply["results"][0]["code"], "row_changed");
    assert!(fixture.publisher.calls.lock().unwrap().is_empty());
    assert!(runtime
        .calls
        .lock()
        .unwrap()
        .iter()
        .all(|(method, _)| method != REVOKE));
}

#[allow(dead_code)]
pub async fn assert_replacement_drops_completed_removal() {
    let carrier = fixture();
    let old = &carrier["verified_applied"];
    let new = &carrier["unconfirmed"];
    let runtime = FleetRuntime::new(vec![provider_row(old, &[LOCAL, PEER])], None, true);
    let fixture = DurableFixture::open_with_machine(runtime.clone(), false, Some(LOCAL)).await;
    let request = scoped("all_computers", vec![target(&old["id"])]);
    let reply = permissions::confirmed_phone_revoke(&fixture.handler, request)
        .await
        .unwrap();
    assert_eq!(reply["results"][0]["outcome"], "pending");
    let event_id = fixture.publisher.calls.lock().unwrap()[0].revoke_id.clone();
    let mut removal = carrier["queued_revoke"].clone();
    persist_removal_record(&fixture, &event_id, &removal);
    apply_removal(&mut removal);
    *runtime.status.lock().unwrap() = Some(vec![removal, new.clone()]);
    runtime.rows.lock().unwrap().clear();
    let completed = list(&fixture.handler, json!({})).await;
    assert_eq!(grant(&completed)["revoke"]["complete"], true);
    assert_eq!(kept_count(&fixture), 1);

    // Another permission can have the same row key, for example for one tool.
    let replacement = provider_row(new, &[LOCAL, PEER]);
    let mut another = replacement.clone();
    another["id"] = json!("another-row");
    *runtime.rows.lock().unwrap() = vec![another];
    let beside = list(&fixture.handler, json!({})).await;
    let rows = beside["modules"][0]["grants"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().any(|row| row["revoke"]["complete"] == true));
    assert_eq!(kept_count(&fixture), 1);

    *runtime.rows.lock().unwrap() = vec![replacement];
    let replaced = list(&fixture.handler, json!({})).await;
    assert_eq!(
        replaced["modules"][0]["grants"].as_array().unwrap().len(),
        1
    );
    assert_eq!(grant(&replaced)["fleet"]["grant_id"], new["id"]);
    assert!(grant(&replaced).get("revoke").is_none());
    assert_eq!(kept_count(&fixture), 0);
}

#[allow(dead_code)]
pub async fn assert_local_marker_comes_from_hello() {
    let old = &fixture()["verified_applied"];
    let runtime = FleetRuntime::new(vec![provider_row(old, &[LOCAL, PEER])], None, true);
    for (stamped, expected) in [(None, None), (Some(PEER), Some(1))] {
        let fixture = DurableFixture::open_with_machine(runtime.clone(), false, stamped).await;
        let reply = list(&fixture.handler, json!({})).await;
        let computers = grant(&reply)["fleet"]["computers"].as_array().unwrap();
        for (i, computer) in computers.iter().enumerate() {
            if expected == Some(i) {
                assert_eq!(computer["this_computer"], true);
            } else {
                assert!(computer.get("this_computer").is_none());
            }
        }
    }
}
