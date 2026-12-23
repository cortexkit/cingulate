//! Replays the Credential Vault's Permissions-page recordings for fleet and local
//! secret permissions through Approvals' real `permissions.list_all` and
//! `permissions.revoke` handlers. The inputs are vendored in
//! `test-vectors/permissions-secret-fleet-served-v1/inputs/`: `cases.json` from
//! provider tag `permissions-secret-fleet-v1`, and `removals.json` from provider
//! tag `secret-fleet-readers-v1.1`, of which only the parts that reach Approvals
//! are replayed.
//!
//! The vault's recorded `permissions.list` and `permissions.revoke` bytes answer
//! for a fake `claustrum` provider, and a fake Connected Devices reports every
//! listed grant `applied` on the vault's computer. Each test prints a table of
//! case, what the recording expects, what Approvals did and the verdict; run
//! with `--nocapture` to see it.
//!
//! Every operator request and reply Approvals serves is also compared byte for
//! byte with the committed frames in `test-vectors/permissions-secret-fleet-served-v1/`.
//! After a deliberate change to what Approvals serves, run with
//! `CK_EMIT_SERVED_FRAMES=1` to rewrite those frames and their `SHA256SUMS`.

#[path = "support/permissions.rs"]
mod permissions;

use std::{
    collections::{BTreeSet, VecDeque},
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use ck_cingulate::{Handler, PermissionsCallError, PermissionsCatalog, PermissionsRuntime};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use self::permissions::{DurableFixture, Provider, Runtime};

const MODULE: &str = "claustrum";
/// The vault's computer, which is also the computer Approvals runs on.
const VAULT: &str = "0000000000000000000000000000000a";
const COMPUTER_NAME: &str = "My Computer";
const CORPUS: &str = "permissions-secret-fleet-served-v1";
/// SHA-256 of `cases.json` as provider tag `permissions-secret-fleet-v1` ships it.
const CASES_SHA256: &str = "c43311f15f125632a63a6eea1eede10076900637c5300e01a746e15c2f35680b";
/// SHA-256 of `removals.json` as provider tag `secret-fleet-readers-v1.1` ships it.
const REMOVALS_SHA256: &str = "c797093e3bbc352487d2355c1817770a5cb18f4462b9f1cd8153b71a432b9bea";
const SERVED_FRAME_FILES: [&str; 9] = [
    "list-all.json",
    "list-all-agent.json",
    "revoke-targets-this-computer.json",
    "revoke-local.json",
    "revoke-local-legacy.json",
    "revoke-legacy.json",
    "revoke-repeated.json",
    "non-home-list-and-revoke.json",
    "non-home-revoke-legacy.json",
];
/// The frames this run has rewritten when `CK_EMIT_SERVED_FRAMES` is set. Cargo
/// runs this file's tests in parallel, so the lock also serializes the writes,
/// and the last test to finish lists every frame in `SHA256SUMS`.
static EMITTED: Mutex<BTreeSet<&'static str>> = Mutex::new(BTreeSet::new());
/// The capabilities the fake vault declares. The samples don't say whether the
/// vault also takes durable revokes, so each replay runs both ways; the request
/// Approvals sends to the vault must be the same either way, while
/// `fleet.revoke_all` in a listing depends on them.
const DECLARATIONS: [(&str, &[&str]); 2] = [
    ("permissions/v1", &[]),
    (
        "permissions/v1 + grant-revoke/v1 + grant-revoke-fleet/v1",
        &["grant-revoke/v1", "grant-revoke-fleet/v1"],
    ),
];

/// Whether a vault capability set lets shared rows offer removal on all computers.
fn offers_revoke_all(capabilities: &[&str]) -> bool {
    capabilities.contains(&"grant-revoke-fleet/v1") && capabilities.contains(&"grant-revoke/v1")
}

fn corpus() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors")
        .join(CORPUS)
}

/// A served sample in the same shape as the `permissions-fleet-v1` vectors.
fn served_frame(method: &str, request: Value, now_ms: i64, result: Result<Value, Value>) -> Value {
    let stamp = permissions::phone();
    let mut frame = json!({"tag":"permissions-fleet-v1","method":method,"now_ms":now_ms,
        "request":request,
        "route":{"principal":stamp.principal,"operator_surface":stamp.operator_surface,
            "sim_surface":stamp.sim_surface}});
    match result {
        Ok(reply) => frame["reply"] = reply,
        Err(error) => frame["error"] = error,
    }
    frame
}

/// Compare one served frame with its committed bytes, or rewrite it with
/// `CK_EMIT_SERVED_FRAMES=1`. Only the declaration that offers removal on all
/// computers records the frames, because another declaration omits
/// `fleet.revoke_all` and changes the listing hash. `check_list` and
/// `check_revoke` verify every declaration's replies on each replay.
fn check_served_frame(name: &'static str, frame: Value, revoke_all: bool) {
    assert!(SERVED_FRAME_FILES.contains(&name), "unknown frame {name}");
    if !revoke_all {
        return;
    }
    let bytes = serde_json::to_string_pretty(&frame).unwrap() + "\n";
    let dir = corpus();
    let path = dir.join(name);
    let read = || fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    if std::env::var_os("CK_EMIT_SERVED_FRAMES").is_none() {
        assert_eq!(
            read(),
            bytes,
            "{CORPUS}/{name} differs from what Approvals serves; after a deliberate \
             change, rerun with CK_EMIT_SERVED_FRAMES=1 and review the diff"
        );
        return;
    }
    let mut emitted = EMITTED.lock().unwrap();
    if emitted.contains(name) {
        assert_eq!(read(), bytes, "{name} differs between replay variants");
        return;
    }
    fs::write(&path, &bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    emitted.insert(name);

    // The manifest lists this folder's files, not `inputs/`, which has its own.
    let mut names = SERVED_FRAME_FILES.to_vec();
    names.push("README.md");
    names.sort_unstable();
    let mut sums = String::new();
    for name in names {
        // A frame added since the last regeneration may not be written yet.
        if let Ok(bytes) = fs::read(dir.join(name)) {
            sums.push_str(&format!("{:x}  {name}\n", Sha256::digest(bytes)));
        }
    }
    fs::write(dir.join("SHA256SUMS"), sums).unwrap();
}

/// One vendored input, after it matches the provider tag's checksum.
fn input(file: &str, sha256: &str) -> Value {
    let path = corpus().join("inputs").join(file);
    let bytes = fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert_eq!(
        format!("{:x}", Sha256::digest(&bytes)),
        sha256,
        "{file} is not the provider tag's file"
    );
    serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn cases() -> Value {
    input("cases.json", CASES_SHA256)
}

fn removals(tagged: bool) -> Value {
    if tagged {
        input("removals.json", REMOVALS_SHA256)
    } else {
        serde_json::from_str(include_str!(
            "../../../test-vectors/secret-fleet-readers-v1/removals.json"
        ))
        .unwrap()
    }
}

/// The grants of a recorded `permissions.list` reply.
fn grants(reply: &Value) -> Vec<Value> {
    reply["grants"].as_array().expect("recorded grants").clone()
}

/// A fake Credential Vault that answers with recorded bytes, and a fake
/// Connected Devices that reports each listed grant `applied` on this computer.
struct Vault {
    machine: &'static str,
    catalog: Runtime,
    /// The current reply to `permissions.list {}`.
    list: Mutex<Value>,
    /// Recorded `permissions.list` requests with a filter, and their replies.
    filtered: Vec<(Value, Value)>,
    /// The listing that replaces `list` once the first recorded revoke answers.
    after_revoke: Mutex<Option<Value>>,
    /// Recorded `permissions.revoke` params and replies, answered in order.
    revokes: Mutex<VecDeque<(Value, Value)>>,
    /// Every fleet row the vault lists in any state, for the status reads.
    known: Vec<Value>,
    calls: Mutex<Vec<(String, String, Value)>>,
    /// Requests the recording has no reply for.
    unrecorded: Mutex<Vec<String>>,
}

impl Vault {
    fn new(
        machine: &'static str,
        extra_capabilities: &[&str],
        list: Value,
        filtered: Vec<(Value, Value)>,
        after_revoke: Option<Value>,
        revokes: Vec<(Value, Value)>,
    ) -> Arc<Self> {
        let mut provider = Provider::new(MODULE, json!([]));
        provider
            .capabilities
            .extend(extra_capabilities.iter().map(|cap| (*cap).to_owned()));
        let mut known = grants(&list);
        for (_, reply) in &filtered {
            known.extend(grants(reply));
        }
        if let Some(reply) = &after_revoke {
            known.extend(grants(reply));
        }
        Arc::new(Self {
            machine,
            catalog: Runtime::new(vec![provider]),
            list: Mutex::new(list),
            filtered,
            after_revoke: Mutex::new(after_revoke),
            revokes: Mutex::new(revokes.into()),
            known,
            calls: Mutex::new(vec![]),
            unrecorded: Mutex::new(vec![]),
        })
    }

    /// The params of every `permissions.revoke` Approvals sent to the vault.
    fn revokes_sent(&self) -> Vec<Value> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(module, method, _)| module == MODULE && method == "permissions.revoke")
            .map(|(_, _, params)| params.clone())
            .collect()
    }

    fn unrecorded(&self, what: String) -> Result<Value, PermissionsCallError> {
        self.unrecorded.lock().unwrap().push(what);
        Err(PermissionsCallError::Refused("unrecorded_request".into()))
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
        self.calls
            .lock()
            .unwrap()
            .push((module.into(), method.into(), params.clone()));
        match (module, method) {
            (MODULE, "permissions.list") if params == json!({}) => {
                Ok(self.list.lock().unwrap().clone())
            }
            (MODULE, "permissions.list") => {
                match self.filtered.iter().find(|(request, _)| *request == params) {
                    Some((_, reply)) => Ok(reply.clone()),
                    None => self.unrecorded(format!("permissions.list {params}")),
                }
            }
            (MODULE, "permissions.revoke") => {
                let next = self.revokes.lock().unwrap().pop_front();
                match next {
                    Some((request, reply)) if request == params => {
                        if let Some(after) = self.after_revoke.lock().unwrap().take() {
                            *self.list.lock().unwrap() = after;
                        }
                        Ok(reply)
                    }
                    Some((request, _)) => {
                        self.unrecorded(format!("permissions.revoke {params}, recorded {request}"))
                    }
                    None => self.unrecorded(format!("permissions.revoke {params}")),
                }
            }
            ("callosum", "callosum.fleet_record_status") => {
                let records = params["records"].as_array().expect("status records");
                Ok(json!({"records":records.iter().map(|reference| {
                    let listed = self.known.iter().any(|row| {
                        row["fleet"]["grant_id"] == reference["id"]
                            && row["fleet"]["record_digest"] == reference["digest"]
                    });
                    if listed {
                        json!({"id":reference["id"],"digest":reference["digest"],"known":true,
                            "targets":[{"machine_id":self.machine,"state":"applied","revision":1}]})
                    } else {
                        json!({"id":reference["id"],"digest":reference["digest"],"known":false})
                    }
                }).collect::<Vec<_>>()}))
            }
            ("callosum", "callosum.computers_read") => Ok(json!({
                "self":{"machine_id":self.machine,"fingerprint":VAULT,"name":COMPUTER_NAME},
                "computers":[]
            })),
            _ => self.unrecorded(format!("{module} {method} {params}")),
        }
    }
}

/// A recorded vault row as Approvals must serve it. A local row stays unchanged;
/// in a fleet row, each machine id in `fleet.computers` becomes Connected Devices'
/// status for it, and `revoke_all` adds the removal-on-all-computers offer.
fn joined(row: &Value, revoke_all: bool) -> Value {
    let mut row = row.clone();
    if row.get("fleet").is_none() {
        return row;
    }
    let computers: Vec<Value> = row["fleet"]["computers"]
        .as_array()
        .expect("recorded fleet computers")
        .iter()
        .map(|id| {
            json!({"machine_id":id,"name":COMPUTER_NAME,"name_source":"paired",
                "state":"applied","reason":null,"result_at_ms":null,"revision":1,
                "this_computer":true})
        })
        .collect();
    row["fleet"]["computers"] = json!(computers);
    if revoke_all && row["revoke"]["scope"] != "all_computers" {
        row["fleet"]["revoke_all"] = json!(true);
    }
    row
}

/// The first place `actual` differs from `expected`, as a JSON path.
fn first_difference(path: &str, expected: &Value, actual: &Value) -> Option<String> {
    match (expected, actual) {
        (Value::Object(want), Value::Object(got)) => {
            for (key, value) in want {
                let at = format!("{path}.{key}");
                match got.get(key) {
                    Some(served) => {
                        if let Some(found) = first_difference(&at, value, served) {
                            return Some(found);
                        }
                    }
                    None => return Some(format!("{at} missing, recorded {value}")),
                }
            }
            got.keys()
                .find(|key| !want.contains_key(*key))
                .map(|key| format!("{path}.{key} added: {}", got[key]))
        }
        (Value::Array(want), Value::Array(got)) => {
            for (i, (value, served)) in want.iter().zip(got).enumerate() {
                if let Some(found) = first_difference(&format!("{path}[{i}]"), value, served) {
                    return Some(found);
                }
            }
            (want.len() != got.len())
                .then(|| format!("{path} has {} entries, recorded {}", got.len(), want.len()))
        }
        _ => (expected != actual).then(|| format!("{path} is {actual}, recorded {expected}")),
    }
}

/// One row of a replay table. A row whose `problem` is set is a mismatch.
struct Row {
    case: String,
    expected: String,
    actual: String,
    problem: Option<String>,
}

#[derive(Default)]
struct Table(Vec<Row>);

impl Table {
    fn row(
        &mut self,
        case: impl Into<String>,
        expected: impl Into<String>,
        actual: impl Into<String>,
        problem: Option<String>,
    ) {
        self.0.push(Row {
            case: case.into(),
            expected: expected.into(),
            actual: actual.into(),
            problem,
        });
    }

    /// Print the table and fail if any row is a mismatch, naming every one.
    fn finish(self, file: &str) {
        println!("\n### {file}\n");
        println!("| case | expected per the recording | Approvals | verdict |");
        println!("| --- | --- | --- | --- |");
        for row in &self.0 {
            println!(
                "| {} | {} | {} | {} |",
                row.case,
                row.expected,
                row.actual,
                row.problem
                    .as_deref()
                    .map_or_else(|| "pass".to_owned(), |p| format!("MISMATCH: {p}"))
            );
        }
        assert!(!self.0.is_empty(), "{file}: no cases replayed");
        let mismatches: Vec<String> = self
            .0
            .iter()
            .filter_map(|row| {
                row.problem
                    .as_ref()
                    .map(|problem| format!("{}: {problem}", row.case))
            })
            .collect();
        assert!(
            mismatches.is_empty(),
            "{file} mismatches:\n{}",
            mismatches.join("\n")
        );
    }
}

/// The listing in a recorded `{request, reply: {result}}` case, after checking
/// the request is the one Approvals sends.
fn recorded_list(case: &Value, params: Value) -> Value {
    assert_eq!(case["request"]["method"], "permissions.list");
    assert_eq!(case["request"]["params"], params);
    case["reply"]["result"].clone()
}

fn recorded_revoke(case: &Value) -> (Value, Value) {
    assert_eq!(case["request"]["method"], "permissions.revoke");
    (
        case["request"]["params"].clone(),
        case["reply"]["result"].clone(),
    )
}

fn holder_text(row: &Value) -> String {
    let holder = &row["holder"];
    match holder["kind"].as_str() {
        Some("agent") => format!(
            "agent {} workers {}",
            holder["agent_id"].as_str().unwrap_or("?"),
            holder["workers"]
        ),
        Some("flow") => format!(
            "flow {} v{} methods {}",
            holder["flow_id"].as_str().unwrap_or("?"),
            holder["flow_version"],
            row.get("methods").unwrap_or(&Value::Null)
        ),
        _ => holder.to_string(),
    }
}

/// Read `permissions.list_all` on the paired phone's route and add one table
/// row for the whole Claustrum listing and one for each recorded vault row.
/// Return the actual reply so emit mode can record the same bytes that were checked.
async fn check_list(
    table: &mut Table,
    case: &str,
    handler: &Handler,
    request: Value,
    listing: &Value,
    revoke_all: bool,
) -> Value {
    let recorded = grants(listing);
    let expected: Vec<Value> = recorded.iter().map(|row| joined(row, revoke_all)).collect();
    let reply = permissions::call(
        handler,
        &permissions::phone(),
        "permissions.list_all",
        request.clone(),
    )
    .await;
    let reply = match reply {
        Ok(reply) => reply,
        Err(error) => {
            table.row(
                format!("{case}: permissions.list_all {request}"),
                "served",
                format!("refused {error}"),
                Some(format!("refused {error}")),
            );
            return Value::Null;
        }
    };
    let ids: Vec<&Value> = reply["modules"][0]["grants"]
        .as_array()
        .map(|rows| rows.iter().map(|row| &row["id"]).collect())
        .unwrap_or_default();
    table.row(
        format!("{case}: permissions.list_all {request}"),
        format!(
            "one ok `{MODULE}` module with the {} recorded rows in order, local rows unchanged and fleet rows joined `applied` on this computer",
            recorded.len()
        ),
        format!("ids {}", json!(ids)),
        first_difference(
            "modules",
            &json!([{"module":MODULE,"status":"ok","grants":expected}]),
            &reply["modules"],
        ),
    );
    let served = reply["modules"][0]["grants"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    for want in &expected {
        let id = want["id"].as_str().unwrap_or_default();
        let got = served.iter().find(|row| row["id"] == want["id"]);
        let expected_row = if let Some(fleet) = want.get("fleet") {
            format!(
                "{}, subject `{}`, scope `{}`, grant {}, unchanged",
                holder_text(want),
                want["subject_label"].as_str().unwrap_or("?"),
                want["scope"].as_str().unwrap_or("?"),
                fleet["grant_id"].as_str().unwrap_or("?")
            )
        } else {
            format!(
                "{}, subject `{}`, scope `{}`, no `fleet`, unchanged",
                holder_text(want),
                want["subject_label"].as_str().unwrap_or("?"),
                want["scope"].as_str().unwrap_or("?")
            )
        };
        let actual_row = got.map_or_else(
            || "not served".to_owned(),
            |row| {
                if let Some(fleet) = row.get("fleet") {
                    format!(
                        "{}, fleet.computers[0] {} {}",
                        holder_text(row),
                        fleet["computers"][0]["state"],
                        fleet["computers"][0]["name"]
                    )
                } else {
                    format!("{}, no `fleet` member", holder_text(row))
                }
            },
        );
        table.row(
            format!("{case}: row `{id}`"),
            expected_row,
            actual_row,
            match got {
                Some(row) => first_difference("row", want, row),
                None => Some("row not served".into()),
            },
        );
    }
    reply
}

fn result_text(result: &Result<Value, Value>) -> String {
    match result {
        Ok(reply) => reply.to_string(),
        Err(error) => format!("error {error}"),
    }
}

/// A table row for one revoke: Approvals' reply and every revoke it sent the
/// vault during the call must be exactly the expected ones.
fn check_revoke(
    table: &mut Table,
    case: String,
    result: &Result<Value, Value>,
    expected: &Value,
    sent: &[Value],
    forwarded: &[Value],
) {
    let mut problems = vec![];
    match result {
        Ok(reply) if reply == expected => {}
        _ => problems.push(format!("reply {}", result_text(result))),
    }
    if sent != forwarded {
        problems.push(format!(
            "sent the vault {}, recorded {}",
            json!(sent),
            json!(forwarded)
        ));
    }
    table.row(
        case,
        format!("vault gets {}; reply {expected}", json!(forwarded)),
        format!("vault got {}; reply {}", json!(sent), result_text(result)),
        (!problems.is_empty()).then(|| problems.join("; ")),
    );
}

/// The revokes Approvals sent the vault since `before` were sent.
fn sent_since(vault: &Vault, before: usize) -> Vec<Value> {
    vault.revokes_sent()[before..].to_vec()
}

fn unrecorded_row(table: &mut Table, case: &str, vault: &Vault) {
    let unrecorded = vault.unrecorded.lock().unwrap().clone();
    table.row(
        format!("{case}: requests to the fake vault"),
        "only recorded requests",
        if unrecorded.is_empty() {
            "only recorded requests".to_owned()
        } else {
            format!("{unrecorded:?}")
        },
        (!unrecorded.is_empty()).then(|| format!("unrecorded requests {unrecorded:?}")),
    );
}

/// When the recordings were made, so the clock is not before the grants.
fn recorded_now(listing: &Value) -> i64 {
    grants(listing)
        .iter()
        .filter_map(|row| row["granted_at_ms"].as_i64())
        .max()
        .expect("granted_at_ms")
        + 1_000
}

#[tokio::test]
async fn vault_fleet_secret_rows_list_through_approvals_unchanged() {
    let cases = cases();
    let list = recorded_list(&cases["list"], json!({}));
    let agent = json!({"agent_id":"agent_example_a"});
    let list_agent = recorded_list(&cases["list_agent"], agent.clone());
    let mut table = Table::default();
    let now = recorded_now(&list);
    for (declared, capabilities) in DECLARATIONS {
        let revoke_all = offers_revoke_all(capabilities);
        let vault = Vault::new(
            VAULT,
            capabilities,
            list.clone(),
            vec![(agent.clone(), list_agent.clone())],
            None,
            vec![],
        );
        let fixture = DurableFixture::open_with_machine(vault.clone(), false, Some(VAULT)).await;
        fixture.set_now(now);
        let served = check_list(
            &mut table,
            &format!("[{declared}] list"),
            &fixture.handler,
            json!({}),
            &list,
            revoke_all,
        )
        .await;
        check_served_frame(
            "list-all.json",
            served_frame("permissions.list_all", json!({}), now, Ok(served)),
            revoke_all,
        );
        let served = check_list(
            &mut table,
            &format!("[{declared}] list_agent"),
            &fixture.handler,
            agent.clone(),
            &list_agent,
            revoke_all,
        )
        .await;
        check_served_frame(
            "list-all-agent.json",
            served_frame("permissions.list_all", agent.clone(), now, Ok(served)),
            revoke_all,
        );
        unrecorded_row(
            &mut table,
            &format!("[{declared}] list and list_agent"),
            &vault,
        );
    }
    table.finish("permissions-secret-fleet-v1 cases.json: list, list_agent");
}

#[tokio::test]
async fn vault_fleet_secret_revokes_through_approvals_map_the_recorded_replies() {
    let cases = cases();
    let list = recorded_list(&cases["list"], json!({}));
    let after = recorded_list(&cases["list_after_revoke"], json!({}));
    let revoke = recorded_revoke(&cases["revoke"]);
    let repeated = recorded_revoke(&cases["revoke_repeated"]);
    let id = revoke.0["id"].clone();
    let head_only = grants(&list)
        .into_iter()
        .find(|row| row["id"] == id)
        .expect("the revoked row is listed");
    assert_eq!(head_only["holder"]["workers"], false, "head-only row");
    let fleet = &head_only["fleet"];
    let targets = json!({"scope":"this_computer","targets":[{
        "module":MODULE,"id":id,"row_key":fleet["row_key"],"grant_id":fleet["grant_id"]
    }]});
    let legacy = json!({"module":MODULE,"id":id});
    let now = recorded_now(&list);
    let mut table = Table::default();
    for (declared, capabilities) in DECLARATIONS {
        let revoke_all = offers_revoke_all(capabilities);
        // The targets form, then both repeats.
        let vault = Vault::new(
            VAULT,
            capabilities,
            list.clone(),
            vec![],
            Some(after.clone()),
            vec![revoke.clone(), repeated.clone()],
        );
        let fixture = DurableFixture::open_with_machine(vault.clone(), false, Some(VAULT)).await;
        fixture.set_now(now);
        let result = permissions::confirmed_phone_revoke(&fixture.handler, targets.clone()).await;
        check_revoke(
            &mut table,
            format!("[{declared}] revoke: targets `this_computer` with grant_id and row_key"),
            &result,
            &json!({"results":[{"module":MODULE,"id":id,"row_key":fleet["row_key"],
                "outcome":revoke.1["outcome"]}]}),
            &sent_since(&vault, 0),
            std::slice::from_ref(&revoke.0),
        );
        let served_after = check_list(
            &mut table,
            &format!("[{declared}] list_after_revoke (targets form)"),
            &fixture.handler,
            json!({}),
            &after,
            revoke_all,
        )
        .await;
        let mut served = served_frame("permissions.revoke", targets.clone(), now, result.clone());
        served["list_after"] =
            served_frame("permissions.list_all", json!({}), now, Ok(served_after));
        check_served_frame("revoke-targets-this-computer.json", served, revoke_all);
        // Approvals checks a reviewed fleet identity against the vault's
        // listing before it sends anything, so a repeat of the targets form
        // never reaches the vault once the row is gone. The refusal names the
        // row key the request carried.
        let before = vault.revokes_sent().len();
        let result = permissions::routed_revoke(
            &fixture.handler,
            permissions::phone_bind(),
            targets.clone(),
            None,
        )
        .await;
        check_revoke(
            &mut table,
            format!("[{declared}] repeat of the targets form (contract: `row_changed`)"),
            &result,
            &json!({"results":[{"module":MODULE,"id":id,"row_key":fleet["row_key"],
                "outcome":"refused","code":"row_changed"}]}),
            &sent_since(&vault, before),
            &[],
        );
        let before = vault.revokes_sent().len();
        let result = permissions::confirmed_phone_revoke(&fixture.handler, legacy.clone()).await;
        check_revoke(
            &mut table,
            format!("[{declared}] revoke_repeated: legacy `{{module, id}}` after the targets form"),
            &result,
            &json!({"outcome":"already_gone"}),
            &sent_since(&vault, before),
            std::slice::from_ref(&repeated.0),
        );
        unrecorded_row(&mut table, &format!("[{declared}] targets form"), &vault);

        // The legacy form, then its repeat.
        let vault = Vault::new(
            VAULT,
            capabilities,
            list.clone(),
            vec![],
            Some(after.clone()),
            vec![revoke.clone(), repeated.clone()],
        );
        let fixture = DurableFixture::open_with_machine(vault.clone(), false, Some(VAULT)).await;
        fixture.set_now(now);
        let result = permissions::confirmed_phone_revoke(&fixture.handler, legacy.clone()).await;
        check_revoke(
            &mut table,
            format!("[{declared}] revoke: legacy `{{module, id}}`"),
            &result,
            &json!({"outcome":revoke.1["outcome"]}),
            &sent_since(&vault, 0),
            std::slice::from_ref(&revoke.0),
        );
        check_served_frame(
            "revoke-legacy.json",
            served_frame("permissions.revoke", legacy.clone(), now, result.clone()),
            revoke_all,
        );
        check_list(
            &mut table,
            &format!("[{declared}] list_after_revoke (legacy form)"),
            &fixture.handler,
            json!({}),
            &after,
            revoke_all,
        )
        .await;
        let before = vault.revokes_sent().len();
        let result = permissions::confirmed_phone_revoke(&fixture.handler, legacy.clone()).await;
        check_revoke(
            &mut table,
            format!("[{declared}] revoke_repeated: legacy `{{module, id}}`"),
            &result,
            &json!({"outcome":"already_gone"}),
            &sent_since(&vault, before),
            std::slice::from_ref(&repeated.0),
        );
        check_served_frame(
            "revoke-repeated.json",
            served_frame("permissions.revoke", legacy.clone(), now, result.clone()),
            revoke_all,
        );
        unrecorded_row(&mut table, &format!("[{declared}] legacy form"), &vault);
    }
    table.finish(
        "permissions-secret-fleet-v1 cases.json: revoke, list_after_revoke, revoke_repeated",
    );
}

#[tokio::test]
async fn vault_local_secret_revoke_through_approvals_maps_the_recorded_reply() {
    let cases = cases();
    let list = recorded_list(&cases["list"], json!({}));
    let after = recorded_list(&cases["list_after_revoke"], json!({}));
    let revoke = recorded_revoke(&cases["revoke_local"]);
    let id = revoke.0["id"].clone();
    let sudo = grants(&list)
        .into_iter()
        .find(|row| row["id"] == id)
        .expect("the revoked local row is listed");
    assert_eq!(sudo["scope"], "local_sudo");
    assert!(sudo.get("fleet").is_none(), "the sudo row is local");
    let legacy = json!({"module":MODULE,"id":id});
    let targets = json!({"scope":"this_computer","targets":[{
        "module":MODULE,"id":id
    }]});
    assert!(targets["targets"][0].get("grant_id").is_none());
    let now = recorded_now(&list);
    let mut table = Table::default();
    for (declared, capabilities) in DECLARATIONS {
        let revoke_all = offers_revoke_all(capabilities);
        let vault = Vault::new(
            VAULT,
            capabilities,
            list.clone(),
            vec![],
            Some(after.clone()),
            vec![revoke.clone()],
        );
        let fixture = DurableFixture::open_with_machine(vault.clone(), false, Some(VAULT)).await;
        fixture.set_now(now);
        let result = permissions::confirmed_phone_revoke(&fixture.handler, targets.clone()).await;
        check_revoke(
            &mut table,
            format!("[{declared}] revoke_local: targets `this_computer` without grant_id"),
            &result,
            &json!({"results":[{"module":MODULE,"id":id,
                "outcome":revoke.1["outcome"]}]}),
            &sent_since(&vault, 0),
            std::slice::from_ref(&revoke.0),
        );
        let served_after = check_list(
            &mut table,
            &format!("[{declared}] list_after_revoke (local targets form)"),
            &fixture.handler,
            json!({}),
            &after,
            revoke_all,
        )
        .await;
        let mut served = served_frame("permissions.revoke", targets.clone(), now, result.clone());
        served["list_after"] =
            served_frame("permissions.list_all", json!({}), now, Ok(served_after));
        check_served_frame("revoke-local.json", served, revoke_all);
        unrecorded_row(
            &mut table,
            &format!("[{declared}] local targets form"),
            &vault,
        );

        let vault = Vault::new(
            VAULT,
            capabilities,
            list.clone(),
            vec![],
            Some(after.clone()),
            vec![revoke.clone()],
        );
        let fixture = DurableFixture::open_with_machine(vault.clone(), false, Some(VAULT)).await;
        fixture.set_now(now);
        let result = permissions::confirmed_phone_revoke(&fixture.handler, legacy.clone()).await;
        check_revoke(
            &mut table,
            format!("[{declared}] revoke_local: legacy `{{module, id}}`"),
            &result,
            &json!({"outcome":revoke.1["outcome"]}),
            &sent_since(&vault, 0),
            std::slice::from_ref(&revoke.0),
        );
        let served_after = check_list(
            &mut table,
            &format!("[{declared}] list_after_revoke (local legacy form)"),
            &fixture.handler,
            json!({}),
            &after,
            revoke_all,
        )
        .await;
        let mut served = served_frame("permissions.revoke", legacy.clone(), now, result.clone());
        served["list_after"] =
            served_frame("permissions.list_all", json!({}), now, Ok(served_after));
        check_served_frame("revoke-local-legacy.json", served, revoke_all);
        unrecorded_row(
            &mut table,
            &format!("[{declared}] local legacy form"),
            &vault,
        );
    }
    table.finish("permissions-secret-fleet-v1 cases.json: revoke_local, list_after_revoke");
}

#[tokio::test]
async fn fleet_not_home_vault_row_and_revoke_through_approvals() {
    check_fleet_not_home(true).await;
}

#[tokio::test]
async fn v1_fleet_not_home_vault_row_and_revoke_still_replays_through_approvals() {
    check_fleet_not_home(false).await;
}

async fn check_fleet_not_home(tagged: bool) {
    let machine = if tagged {
        "0000000000000000000000000000000b"
    } else {
        VAULT
    };
    let removals = removals(tagged);
    let vault_case = removals
        .as_array()
        .expect("removals cases")
        .iter()
        .find(|case| case["vault"] == "fleet-not-home")
        .expect("fleet-not-home vault");
    let steps = vault_case["calls"]
        .as_array()
        .unwrap()
        .iter()
        .find(|call| call["call"] == "permissions.revoke")
        .expect("permissions.revoke call")["steps"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(steps.len(), 2, "list, then revoke");
    // The vault recorded its signed admin route, whose params add `op` and
    // `v`; Approvals calls the same handlers as `permissions.list {}` and
    // `permissions.revoke {id}`.
    assert_eq!(steps[0]["params"], json!({"op":"permissions.list","v":1}));
    assert_eq!(steps[1]["params"]["op"], "permissions.revoke");
    let listing = steps[0]["reply"].clone();
    let forwarded = json!({"id":steps[1]["params"]["id"]});
    let reply = steps[1]["reply"].clone();
    let row = grants(&listing)
        .into_iter()
        .find(|row| row["id"] == forwarded["id"])
        .expect("the revoked row is listed");
    let fleet = &row["fleet"];
    let targets = json!({"scope":"this_computer","targets":[{
        "module":MODULE,"id":row["id"],"row_key":fleet["row_key"],"grant_id":fleet["grant_id"]
    }]});
    let legacy = json!({"module":MODULE,"id":row["id"]});
    let after = json!({"grants":[]});
    let now = recorded_now(&listing);
    let mut table = Table::default();
    for (declared, capabilities) in DECLARATIONS {
        let revoke_all = offers_revoke_all(capabilities);
        let vault = Vault::new(
            machine,
            capabilities,
            listing.clone(),
            vec![],
            Some(after.clone()),
            vec![(forwarded.clone(), reply.clone())],
        );
        let fixture = DurableFixture::open_with_machine(vault.clone(), false, Some(machine)).await;
        fixture.set_now(now);
        let served_list = check_list(
            &mut table,
            &format!("[{declared}] fleet-not-home permissions.list"),
            &fixture.handler,
            json!({}),
            &listing,
            revoke_all,
        )
        .await;
        let result = permissions::confirmed_phone_revoke(&fixture.handler, targets.clone()).await;
        check_revoke(
            &mut table,
            format!("[{declared}] fleet-not-home permissions.revoke: targets `this_computer`"),
            &result,
            &json!({"results":[{"module":MODULE,"id":row["id"],"row_key":fleet["row_key"],
                "outcome":reply["outcome"]}]}),
            &sent_since(&vault, 0),
            std::slice::from_ref(&forwarded),
        );
        if tagged {
            let mut served = served_frame("permissions.list_all", json!({}), now, Ok(served_list));
            served["revoke"] = served_frame("permissions.revoke", targets.clone(), now, result);
            check_served_frame("non-home-list-and-revoke.json", served, revoke_all);
        }
        unrecorded_row(&mut table, &format!("[{declared}] fleet-not-home"), &vault);

        let vault = Vault::new(
            machine,
            capabilities,
            listing.clone(),
            vec![],
            Some(after.clone()),
            vec![(forwarded.clone(), reply.clone())],
        );
        let fixture = DurableFixture::open_with_machine(vault.clone(), false, Some(machine)).await;
        fixture.set_now(now);
        let result = permissions::confirmed_phone_revoke(&fixture.handler, legacy.clone()).await;
        check_revoke(
            &mut table,
            format!("[{declared}] fleet-not-home permissions.revoke: legacy `{{module, id}}`"),
            &result,
            &json!({"outcome":reply["outcome"]}),
            &sent_since(&vault, 0),
            std::slice::from_ref(&forwarded),
        );
        let served_after = check_list(
            &mut table,
            &format!("[{declared}] fleet-not-home list after legacy revoke"),
            &fixture.handler,
            json!({}),
            &after,
            revoke_all,
        )
        .await;
        if tagged {
            let mut served = served_frame("permissions.revoke", legacy.clone(), now, result);
            served["list_after"] =
                served_frame("permissions.list_all", json!({}), now, Ok(served_after));
            check_served_frame("non-home-revoke-legacy.json", served, revoke_all);
        }
        unrecorded_row(
            &mut table,
            &format!("[{declared}] fleet-not-home legacy form"),
            &vault,
        );
    }
    table.finish(if tagged {
        "secret-fleet-readers-v1.1 removals.json: fleet-not-home"
    } else {
        "secret-fleet-readers-v1 removals.json: fleet-not-home"
    });
}
