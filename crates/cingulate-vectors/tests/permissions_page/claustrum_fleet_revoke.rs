use crate::served_permissions as permissions;

use async_trait::async_trait;
use ck_cingulate::{PermissionsCallError, PermissionsCatalog, PermissionsRuntime};
use permissions::{DurableFixture, Provider, RoutedPermissions, Runtime};
use serde_json::{json, value::RawValue, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use subc_client_rs::test_support::{ModuleHarness, OperatorAnswer, OperatorRefusal};
use subc_protocol::session::OperatorConfirmKind;
use tracing_subscriber::{
    layer::{Context, SubscriberExt},
    Layer,
};

const FIXTURE: &[u8] =
    include_bytes!("../../../ck-cingulate/tests/fixtures/claustrum-fleet-revoke-v1/cases.json");
const CHECKSUM: &str =
    include_str!("../../../ck-cingulate/tests/fixtures/claustrum-fleet-revoke-v1/SHA256SUMS");
const LOCAL: &str = "0000000000000000000000000000000a";
const MODULE: &str = "claustrum";
const LIST: &str = "permissions.list";
const LIST_ALL: &str = "permissions.list_all";
const REVOKE: &str = "permissions.revoke";

type Cases = BTreeMap<&'static str, &'static RawValue>;

fn cases() -> Cases {
    serde_json::from_slice(FIXTURE).unwrap()
}

struct ResponseSample {
    params: Value,
    body: &'static RawValue,
}

impl ResponseSample {
    fn new(cases: &Cases, name: &str, method: &str) -> Self {
        let fields: Cases = serde_json::from_str(cases[name].get()).unwrap();
        let request: Value = serde_json::from_str(fields["request"].get()).unwrap();
        assert_eq!(request["method"], method, "{name}");
        assert_eq!(fields["reply_frame"].get(), "\"response\"", "{name}");
        Self {
            params: request["params"].clone(),
            body: fields["reply"],
        }
    }

    fn result(&self) -> Value {
        // The real permissions runtime unwraps the response before the handler sees it.
        let mut body: Value = serde_json::from_slice(self.body.get().as_bytes()).unwrap();
        body.as_object_mut().unwrap().remove("result").unwrap()
    }
}

struct Vault {
    catalog: Runtime,
    list: ResponseSample,
    revoke: ResponseSample,
    repeated: ResponseSample,
    forwarded: Mutex<Vec<Value>>,
}

impl Vault {
    fn new(cases: &Cases, list: &str) -> Arc<Self> {
        Arc::new(Self {
            catalog: Runtime::new(vec![Provider::new(MODULE, json!([]))]),
            list: ResponseSample::new(cases, list, LIST),
            revoke: ResponseSample::new(cases, "revoke", REVOKE),
            repeated: ResponseSample::new(cases, "revoke_repeated", REVOKE),
            forwarded: Mutex::new(Vec::new()),
        })
    }

    fn assert_forwarded(&self, expected: &[Value]) {
        assert_eq!(*self.forwarded.lock().unwrap(), expected);
    }
}

#[async_trait]
impl PermissionsRuntime for Vault {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        self.catalog.catalog().await
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        Ok(match (module, method) {
            (MODULE, LIST) => {
                assert_eq!(params, self.list.params);
                if self.forwarded.lock().unwrap().is_empty() {
                    self.list.result()
                } else {
                    // The Vault removes the row from its inventory on the first revoke.
                    json!({"grants":[]})
                }
            }
            (MODULE, REVOKE) => {
                let mut forwarded = self.forwarded.lock().unwrap();
                let sample = match forwarded.len() {
                    0 => &self.revoke,
                    1 => &self.repeated,
                    _ => panic!("unexpected third Vault revoke"),
                };
                assert_eq!(params, sample.params);
                forwarded.push(params);
                sample.result()
            }
            ("callosum", "callosum.fleet_record_status") => {
                let result = self.list.result();
                let fleet = &result["grants"][0]["fleet"];
                let id = &fleet["grant_id"];
                let digest = &fleet["record_digest"];
                assert_eq!(params, json!({"records":[{"id":id,"digest":digest}]}));
                json!({"records":[{
                    "id":id,"digest":digest,"known":true,
                    "targets":[{"machine_id":LOCAL,"state":"applied","revision":1}]
                }]})
            }
            ("callosum", "callosum.computers_read") => json!({
                "self":{"machine_id":LOCAL,"fingerprint":LOCAL,"name":"My Computer"},
                "computers":[]
            }),
            _ => panic!("unexpected provider call {module} {method}"),
        })
    }
}

#[derive(Clone, Default)]
struct Warnings(Arc<Mutex<Vec<&'static str>>>);

impl<S: tracing::Subscriber> Layer<S> for Warnings {
    fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
        if *event.metadata().level() <= tracing::Level::WARN {
            self.0.lock().unwrap().push(event.metadata().target());
        }
    }
}

#[test]
fn vault_fixture_matches_the_producer_checksum() {
    assert_eq!(
        format!("{:x}  cases.json\n", Sha256::digest(FIXTURE)),
        CHECKSUM
    );
}

#[tokio::test]
async fn vault_list_samples_join_without_dropping_fleet_metadata() {
    let cases = cases();
    for (name, _) in cases.iter().filter(|(name, _)| name.starts_with("list_")) {
        let runtime = Vault::new(&cases, name);
        let provider = runtime.list.result();
        let fixture = DurableFixture::open_with_machine(runtime, false, Some(LOCAL)).await;
        let warnings = Warnings::default();
        // The current-thread test runtime also runs the spawned provider list task.
        let reply = {
            let _guard = tracing::subscriber::set_default(
                tracing_subscriber::registry().with(warnings.clone()),
            );
            permissions::call(&fixture.handler, &permissions::phone(), LIST_ALL, json!({}))
                .await
                .unwrap()
        };
        assert!(
            warnings.0.lock().unwrap().is_empty(),
            "{name}: unexpected reader warnings"
        );
        assert_eq!(
            reply["fleet_status_read_at_ms"],
            permissions::NOW_MS,
            "{name}"
        );
        let modules = reply["modules"].as_array().unwrap();
        assert_eq!(modules.len(), 1, "{name}");
        assert_eq!(modules[0]["module"], MODULE, "{name}");
        assert_eq!(modules[0]["status"], "ok", "{name}");
        let actual = modules[0]["grants"].as_array().unwrap();
        let expected = provider["grants"].as_array().unwrap();
        assert_eq!(actual.len(), expected.len(), "{name}");
        for (joined, raw) in actual.iter().zip(expected) {
            assert_eq!(joined["id"], raw["id"], "{name}");
            for key in ["grant_id", "record_digest", "row_key"] {
                assert_eq!(
                    joined["fleet"][key], raw["fleet"][key],
                    "{name}: fleet.{key}"
                );
            }
            assert_eq!(joined.get("problem"), raw.get("problem"), "{name}");
            assert!(joined.get("fleet_status_unavailable").is_none(), "{name}");
            let computers = joined["fleet"]["computers"].as_array().unwrap();
            let machines = computers
                .iter()
                .map(|row| &row["machine_id"])
                .collect::<Vec<_>>();
            assert_eq!(json!(machines), raw["fleet"]["computers"], "{name}");
            assert_eq!(computers[0]["state"], "applied", "{name}");
            assert_eq!(computers[0]["name"], "My Computer", "{name}");
            assert_eq!(computers[0]["this_computer"], true, "{name}");
        }
    }
}

#[tokio::test]
async fn vault_revoke_replays_first_removal_and_distinguishes_the_scoped_and_direct_retry() {
    let runtime = Vault::new(&cases(), "list_replaced");
    let fixture = DurableFixture::open_with_machine(runtime.clone(), false, Some(LOCAL)).await;
    let reviewed = runtime.list.result();
    let row = &reviewed["grants"][0];
    let id = &row["id"];
    let row_key = &row["fleet"]["row_key"];
    let scoped = json!({"scope":"this_computer","targets":[{
        "module":MODULE,"id":id,"row_key":row_key,"grant_id":row["fleet"]["grant_id"]
    }]});

    let mut daemon = ModuleHarness::start(
        |_| RoutedPermissions(fixture.handler.clone()),
        [
            OperatorAnswer::Refused {
                refusal: OperatorRefusal::Declined,
                reason: "operator declined".into(),
            },
            OperatorAnswer::Confirmed,
            OperatorAnswer::Confirmed,
        ],
    )
    .await;
    let route = daemon.bind_route(permissions::phone_bind()).await;

    let declined = permissions::request_revoke(&mut daemon, route, scoped.clone())
        .await
        .unwrap();
    assert_eq!(
        declined,
        json!({"results":[{
            "module":MODULE,"id":id,"row_key":row_key,"outcome":"refused","code":"operator_confirmation_declined"
        }]})
    );
    assert_eq!(daemon.confirm_requests().count(), 1);
    runtime.assert_forwarded(&[]);

    let revoked = permissions::request_revoke(&mut daemon, route, scoped.clone())
        .await
        .unwrap();
    assert_eq!(
        revoked,
        json!({"results":[{
            "module":MODULE,"id":id,"row_key":row_key,"outcome":"revoked"
        }]}),
        "revoke"
    );
    assert_eq!(daemon.confirm_requests().count(), 2);
    runtime.assert_forwarded(std::slice::from_ref(&runtime.revoke.params));

    let repeated = permissions::request_revoke(&mut daemon, route, scoped)
        .await
        .unwrap();
    assert_eq!(
        repeated,
        json!({"results":[{
            "module":MODULE,"id":id,"row_key":row_key,"outcome":"refused","code":"row_changed"
        }]}),
        "revoke_repeated (scoped)"
    );
    assert_eq!(daemon.confirm_requests().count(), 2);
    runtime.assert_forwarded(std::slice::from_ref(&runtime.revoke.params));

    let legacy = permissions::request_revoke(&mut daemon, route, json!({"module":MODULE,"id":id}))
        .await
        .unwrap();
    assert_eq!(
        legacy,
        json!({"outcome":"already_gone"}),
        "revoke_repeated (legacy)"
    );
    runtime.assert_forwarded(&[
        runtime.revoke.params.clone(),
        runtime.repeated.params.clone(),
    ]);

    daemon.shutdown().await;
    assert_eq!(daemon.confirm_requests().count(), 3);
    // The legacy retry names a row the vault no longer lists. A missing row
    // might be a denial, so it gets the device check instead of the silent
    // revoke confirmation.
    let operations = [REVOKE, REVOKE, "permissions.unblock"];
    for ((_, request), operation) in daemon.confirm_requests().zip(operations) {
        assert_eq!(request.route_channel, 7);
        assert_eq!(request.route_epoch, 11);
        assert_eq!(request.kind, Some(OperatorConfirmKind::Operation));
        assert_eq!(request.operation.as_deref(), Some(operation));
    }
    assert!(fixture.publisher.calls.lock().unwrap().is_empty());
}

const START_ROW: &str =
    include_str!("../../../ck-cingulate/tests/fixtures/claustrum-start-row-v1/cases.json");
const DELETE_COMMENTS: &str =
    include_str!("../../../ck-cingulate/tests/fixtures/claustrum-delete-comments-v1/cases.json");

/// The vault with a bot that has its main row and further ones, for example for starting
/// test runs, whose ids are the main one's with a suffix.
struct VaultWithABot {
    catalog: Runtime,
    cases: BTreeMap<String, Value>,
    /// The recorded removal and the list after it.
    removal: (&'static str, &'static str),
    list: Mutex<&'static str>,
    calls: Mutex<Vec<Value>>,
}

impl VaultWithABot {
    fn new(
        recording: &str,
        before: &'static str,
        removal: (&'static str, &'static str),
    ) -> Arc<Self> {
        let cases: Vec<Value> = serde_json::from_str(recording).unwrap();
        let named = cases
            .into_iter()
            .map(|case| (case["case"].as_str().unwrap().to_owned(), case));
        Arc::new(Self {
            catalog: Runtime::new(vec![Provider::new(MODULE, json!([]))]),
            cases: named.collect(),
            removal,
            list: Mutex::new(before),
            calls: Mutex::default(),
        })
    }
    fn rows(&self, list: &str) -> Vec<Value> {
        let rows = self.cases[list]["reply"]["result"]["grants"].as_array();
        rows.unwrap().clone()
    }
}

#[async_trait]
impl PermissionsRuntime for VaultWithABot {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        self.catalog.catalog().await
    }
    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        Ok(match (module, method) {
            (MODULE, LIST) => json!({"grants": self.rows(*self.list.lock().unwrap())}),
            (MODULE, REVOKE) => {
                let (case, next) = self.removal;
                assert_eq!(self.cases[case]["request"]["params"], params);
                *self.list.lock().unwrap() = next;
                self.calls.lock().unwrap().push(json!(case));
                self.cases[case]["reply"]["result"].clone()
            }
            _ => return Err(PermissionsCallError::Refused("unknown_method".into())),
        })
    }
}

#[tokio::test]
async fn a_right_of_its_own_is_removed_without_the_bots_other_rights_and_with_them() {
    let start_row = ("remove-start-row", "list-after-removing-the-start-row");
    let main_row = ("remove-main-row", "list-after-removing-the-main-row");
    let comments = ("remove-delete-comments", "after-remove");
    for (recording, before, removal, row, left) in [
        (START_ROW, "list-before", start_row, 1, vec![0]),
        // Removing the main row ends both, although only one id is sent.
        (START_ROW, "list-before", main_row, 0, vec![]),
        (DELETE_COMMENTS, "before-remove", comments, 1, vec![0, 2]),
    ] {
        let removed = removal.0;
        let vault = VaultWithABot::new(recording, before, removal);
        let fixture = DurableFixture::open_with_machine(vault.clone(), false, Some(LOCAL)).await;
        let list = || async {
            let reply =
                permissions::call(&fixture.handler, &permissions::phone(), LIST_ALL, json!({}))
                    .await
                    .unwrap();
            assert_eq!(reply["modules"][0]["status"], "ok");
            reply["modules"][0]["grants"].as_array().unwrap().clone()
        };
        let shown = |rows: &[Value]| -> Vec<Value> {
            let texts = ["id", "scope_label", "subject_label"];
            rows.iter()
                .map(|row| texts.iter().map(|text| row[*text].clone()).collect())
                .collect()
        };
        let recorded = vault.rows(before);
        let before = list().await;
        assert_eq!(shown(&before), shown(&recorded));

        let target = json!({"module": MODULE, "id": before[row]["id"]});
        let outcome = permissions::confirmed_phone_revoke(&fixture.handler, target)
            .await
            .unwrap();
        assert_eq!(outcome, json!({"outcome": "revoked"}), "{removed}");
        assert_eq!(*vault.calls.lock().unwrap(), [json!(removed)]);

        let left: Vec<_> = left.iter().map(|row| before[*row].clone()).collect();
        assert_eq!(shown(&list().await), shown(&left), "{removed}");
    }
}

const LINKED_ROWS: &str =
    include_str!("../../../ck-cingulate/tests/fixtures/claustrum-github-links-v1/cases.json");

#[tokio::test]
async fn the_vaults_links_are_served_and_a_removal_names_what_ended_with_it() {
    for (before, removal, others) in [
        ("before-main", ("revoke-main", "after-main"), 3),
        ("before-extra", ("revoke-extra", "after-extra"), 0),
    ] {
        let vault = VaultWithABot::new(LINKED_ROWS, before, removal);
        let fixture = DurableFixture::open_with_machine(vault.clone(), false, Some(LOCAL)).await;
        let call = |method, params| {
            let handler = &fixture.handler;
            async move { permissions::call(handler, &permissions::phone(), method, params).await }
        };
        let links = |rows: &[Value]| -> Vec<Value> {
            rows.iter()
                .map(|row| json!([row["id"], row.get("ends_with_row"), row["service"]]))
                .collect()
        };
        for (list, linked) in [(before, 3), (removal.1, if others == 0 { 2 } else { 0 })] {
            let page = call(LIST_ALL, json!({})).await.unwrap();
            let served = page["modules"][0]["grants"].as_array().unwrap();
            assert_eq!(links(served), links(&vault.rows(list)), "{list}");
            let with_link = served
                .iter()
                .filter(|row| row.get("ends_with_row").is_some());
            assert_eq!(with_link.count(), linked, "{list}");
            if list == removal.1 {
                break;
            }
            let case = &vault.cases[removal.0];
            let pressed = &case["request"]["params"]["id"];
            let target = json!({"module": MODULE, "id": pressed});
            let outcome = permissions::confirmed_phone_revoke(&fixture.handler, target)
                .await
                .unwrap();
            // The vault's own answer reaches the app as it is.
            assert_eq!(outcome, case["reply"]["result"]);
            let text = |id: &Value, member: &str| {
                let row = served.iter().find(|row| row["id"] == *id).unwrap();
                row[member].as_str().unwrap().to_owned()
            };
            let label = |id: &Value| text(id, "scope_label");
            let about = text(pressed, "subject_label");
            let history = call("consent.history", json!({})).await.unwrap();
            let entries = history["entries"].as_array().unwrap();
            assert_eq!(entries.len(), 1);
            let more = if others == 0 {
                String::new()
            } else {
                format!(" · and {others} more")
            };
            assert_eq!(
                entries[0]["summary"],
                format!("Revoked · {about} · {}{more}", label(pressed))
            );
            assert_eq!(
                entries[0]["details"][0],
                json!({"label":"About","value":about})
            );
            let ended = outcome["ended"].as_array().cloned().unwrap_or_default();
            for (line, id) in entries[0]["details"]
                .as_array()
                .unwrap()
                .iter()
                .skip(2)
                .zip(&ended)
            {
                assert_eq!(line["value"], label(id));
            }
        }
    }
}
