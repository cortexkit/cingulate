//! Replays the Credential Vault's pre-tag Permissions-page samples for fleet and
//! local secret permissions (`permissions-secret-fleet-v1`) through Approvals' real
//! `permissions.list_all` and `permissions.revoke` handlers, together with the
//! parts of `secret-fleet-readers-v1`'s `removals.json` that reach Approvals.
//!
//! The vault's recorded `permissions.list` and `permissions.revoke` bytes answer
//! for a fake `claustrum` provider, and a fake Connected Devices reports every
//! listed grant `applied` on the vault's computer. The samples are not vendored
//! into `test-vectors/` until the vault tags them. They are read from the
//! git-ignored `.cortexkit/internal-docs/contract-ref/` directories, or from the
//! directories named by `CK_PERMISSIONS_SECRET_FLEET_DIR` and
//! `CK_SECRET_FLEET_READERS_DIR`, and every test here passes without checking
//! anything when they are absent. Each test prints a table of case, what the
//! recording expects, what Approvals did and the verdict; run with
//! `--nocapture` to see it.
//!
//! Setting `CK_EMIT_SERVED_FRAMES` to a directory also writes the actual operator
//! requests and replies, a README naming the source hashes, and `SHA256SUMS`.
//! Without that variable the replay has no output files.

#[path = "support/permissions.rs"]
mod permissions;

use std::{
    collections::VecDeque,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use ck_cingulate::{Handler, PermissionsCallError, PermissionsRuntime};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::consumer::CatalogList;

use self::permissions::{DurableFixture, Provider, Runtime};

const MODULE: &str = "claustrum";
/// The vault's computer, which is also the computer Approvals runs on.
const VAULT: &str = "0000000000000000000000000000000a";
const COMPUTER_NAME: &str = "My Computer";
const CASES: &str = "permissions-secret-fleet-v1-pretag";
const READERS: &str = "secret-fleet-readers-v1-pretag";
const CASES_SHA256: &str = "c43311f15f125632a63a6eea1eede10076900637c5300e01a746e15c2f35680b";
const CASES_SUMS_SHA256: &str = "8640ddc581ef91f16c39a0bfacad9caa75b06c124c82fa10e10001369664393c";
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
/// Serializes emit-mode writes when Cargo runs this integration test's cases in
/// parallel. The last case to finish then includes every frame in SHA256SUMS.
static SERVED_FRAME_LOCK: Mutex<()> = Mutex::new(());
/// `removals.json` was recorded again after its directory's `SUMS.pretag` was
/// written, so that file's checksum disagrees with `SUMS.pretag` and the
/// re-recorded file is pinned here instead.
const REMOVALS_SHA256: &str = "22d19cd146e3f33d1d950da1ca60fea2685cb8e24eb5eb6d7bfe92de6913e3dc";
/// The capabilities the fake vault declares. The samples don't say whether the
/// vault also takes durable revokes, so each revoke replay runs both ways; the
/// request Approvals sends to the vault must be the same either way.
const DECLARATIONS: [(&str, &[&str]); 2] = [
    ("permissions/v1", &[]),
    (
        "permissions/v1 + grant-revoke/v1 + grant-revoke-fleet/v1",
        &["grant-revoke/v1", "grant-revoke-fleet/v1"],
    ),
];

fn sample_dir(variable: &str, name: &str) -> PathBuf {
    std::env::var_os(variable)
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../.cortexkit/internal-docs/contract-ref")
                .join(name)
        })
}

fn parse(path: &Path, bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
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

fn source_sha256(variable: &str, directory: &str, file: &str) -> String {
    let path = sample_dir(variable, directory).join(file);
    let bytes = fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    format!("{:x}", Sha256::digest(bytes))
}

/// Write one opt-in served sample. Replays with different provider capabilities
/// must produce identical bytes, so a repeated name checks rather than replaces
/// a different frame.
fn emit_served_frame(name: &str, frame: Value) {
    let Some(dir) = std::env::var_os("CK_EMIT_SERVED_FRAMES").map(PathBuf::from) else {
        return;
    };
    assert!(SERVED_FRAME_FILES.contains(&name), "unknown frame {name}");
    let bytes = (serde_json::to_string_pretty(&frame).unwrap() + "\n").into_bytes();
    let _guard = SERVED_FRAME_LOCK.lock().unwrap();
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    let path = dir.join(name);
    if let Ok(existing) = fs::read(&path) {
        assert_eq!(existing, bytes, "{name} differs between replay variants");
    } else {
        fs::write(&path, bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    }

    let cases_sum = source_sha256("CK_PERMISSIONS_SECRET_FLEET_DIR", CASES, "cases.json");
    let removals_sum = source_sha256("CK_SECRET_FLEET_READERS_DIR", READERS, "removals.json");
    let readme = format!(
        "# Vault fleet secret Permissions served frames\n\n\
         Approvals' real `permissions.list_all` and `permissions.revoke` handlers produced\n\
         these frames from the Credential Vault's untagged recordings:\n\n\
         - `permissions-secret-fleet-v1-pretag/cases.json`\n  \
         SHA-256 `{cases_sum}`\n\
         - `secret-fleet-readers-v1-pretag/removals.json`\n  \
         SHA-256 `{removals_sum}`\n\n\
         The requests and replies use the `permissions-fleet-v1` served-vector shape.\n"
    );
    fs::write(dir.join("README.md"), readme).unwrap();

    let mut names = SERVED_FRAME_FILES.to_vec();
    names.push("README.md");
    names.sort_unstable();
    let mut sums = String::new();
    for name in names {
        // Other test cases may not have emitted their frames yet.
        if let Ok(bytes) = fs::read(dir.join(name)) {
            sums.push_str(&format!("{:x}  {name}\n", Sha256::digest(bytes)));
        }
    }
    fs::write(dir.join("SHA256SUMS"), sums).unwrap();
}

/// `cases.json` and its `SHA256SUMS`, after both match the pinned re-recorded
/// hashes, or `None` when the samples are not on this machine.
fn cases() -> Option<Value> {
    let dir = sample_dir("CK_PERMISSIONS_SECRET_FLEET_DIR", CASES);
    let Ok(sums) = fs::read(dir.join("SHA256SUMS")) else {
        eprintln!("skipped: no {CASES} samples at {}", dir.display());
        return None;
    };
    assert_eq!(
        format!("{:x}", Sha256::digest(&sums)),
        CASES_SUMS_SHA256,
        "SHA256SUMS is not the re-recorded file"
    );
    let sums = String::from_utf8(sums).expect("SHA256SUMS is UTF-8");
    let mut checked = 0;
    for line in sums.lines().filter(|line| !line.trim().is_empty()) {
        let (sum, name) = line.split_once("  ").expect("SHA256SUMS line");
        let bytes = fs::read(dir.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            format!("{:x}", Sha256::digest(&bytes)),
            sum,
            "{name} does not match SHA256SUMS"
        );
        checked += 1;
    }
    assert_eq!(checked, 1, "SHA256SUMS lists cases.json alone");
    let path = dir.join("cases.json");
    let bytes = fs::read(&path).unwrap();
    assert_eq!(
        format!("{:x}", Sha256::digest(&bytes)),
        CASES_SHA256,
        "cases.json is not the re-recorded file"
    );
    Some(parse(&path, &bytes))
}

/// `removals.json`, after it matches the pinned checksum, or `None` when the
/// samples are not on this machine.
fn removals() -> Option<Value> {
    let path = sample_dir("CK_SECRET_FLEET_READERS_DIR", READERS).join("removals.json");
    let Ok(bytes) = fs::read(&path) else {
        eprintln!("skipped: no {READERS} removals at {}", path.display());
        return None;
    };
    assert_eq!(
        format!("{:x}", Sha256::digest(&bytes)),
        REMOVALS_SHA256,
        "removals.json is not the re-recorded file"
    );
    Some(parse(&path, &bytes))
}

/// The grants of a recorded `permissions.list` reply.
fn grants(reply: &Value) -> Vec<Value> {
    reply["grants"].as_array().expect("recorded grants").clone()
}

/// A fake Credential Vault that answers with recorded bytes, and a fake
/// Connected Devices that reports each listed grant `applied` on this computer.
struct Vault {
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
    async fn catalog(&self) -> Result<CatalogList, String> {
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
                            "targets":[{"machine_id":VAULT,"state":"applied","revision":1}]})
                    } else {
                        json!({"id":reference["id"],"digest":reference["digest"],"known":false})
                    }
                }).collect::<Vec<_>>()}))
            }
            ("callosum", "callosum.computers_read") => Ok(json!({
                "self":{"machine_id":VAULT,"fingerprint":VAULT,"name":COMPUTER_NAME},
                "computers":[]
            })),
            _ => self.unrecorded(format!("{module} {method} {params}")),
        }
    }
}

/// A recorded vault row as Approvals must serve it. A local row stays unchanged;
/// in a fleet row, each machine id in `fleet.computers` becomes Connected Devices'
/// status for it.
fn joined(row: &Value) -> Value {
    let mut row = row.clone();
    if row.get("fleet").is_none() {
        return row;
    }
    let computers: Vec<Value> = row["fleet"]["computers"]
        .as_array()
        .expect("recorded fleet computers")
        .iter()
        .map(|id| {
            assert_eq!(id, VAULT, "the recordings list only the vault's computer");
            json!({"machine_id":VAULT,"name":COMPUTER_NAME,"name_source":"paired",
                "state":"applied","reason":null,"result_at_ms":null,"revision":1,
                "this_computer":true})
        })
        .collect();
    row["fleet"]["computers"] = json!(computers);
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
) -> Value {
    let recorded = grants(listing);
    let expected: Vec<Value> = recorded.iter().map(joined).collect();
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
    let Some(cases) = cases() else { return };
    let list = recorded_list(&cases["list"], json!({}));
    let agent = json!({"agent_id":"agent_example_a"});
    let list_agent = recorded_list(&cases["list_agent"], agent.clone());
    let mut table = Table::default();
    let vault = Vault::new(
        &[],
        list.clone(),
        vec![(agent.clone(), list_agent.clone())],
        None,
        vec![],
    );
    let fixture = DurableFixture::open_with_machine(vault.clone(), false, Some(VAULT)).await;
    let now = recorded_now(&list);
    fixture.set_now(now);
    let served = check_list(&mut table, "list", &fixture.handler, json!({}), &list).await;
    emit_served_frame(
        "list-all.json",
        served_frame("permissions.list_all", json!({}), now, Ok(served)),
    );
    let served = check_list(
        &mut table,
        "list_agent",
        &fixture.handler,
        agent.clone(),
        &list_agent,
    )
    .await;
    emit_served_frame(
        "list-all-agent.json",
        served_frame("permissions.list_all", agent, now, Ok(served)),
    );
    unrecorded_row(&mut table, "list and list_agent", &vault);
    table.finish("permissions-secret-fleet-v1-pretag/cases.json: list, list_agent");
}

#[tokio::test]
async fn vault_fleet_secret_revokes_through_approvals_map_the_recorded_replies() {
    let Some(cases) = cases() else { return };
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
        // The targets form, then both repeats.
        let vault = Vault::new(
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
        )
        .await;
        let mut served = served_frame("permissions.revoke", targets.clone(), now, result.clone());
        served["list_after"] =
            served_frame("permissions.list_all", json!({}), now, Ok(served_after));
        emit_served_frame("revoke-targets-this-computer.json", served);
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
        emit_served_frame(
            "revoke-legacy.json",
            served_frame("permissions.revoke", legacy.clone(), now, result.clone()),
        );
        check_list(
            &mut table,
            &format!("[{declared}] list_after_revoke (legacy form)"),
            &fixture.handler,
            json!({}),
            &after,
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
        emit_served_frame(
            "revoke-repeated.json",
            served_frame("permissions.revoke", legacy.clone(), now, result.clone()),
        );
        unrecorded_row(&mut table, &format!("[{declared}] legacy form"), &vault);
    }
    table.finish(
        "permissions-secret-fleet-v1-pretag/cases.json: revoke, list_after_revoke, revoke_repeated",
    );
}

#[tokio::test]
async fn vault_local_secret_revoke_through_approvals_maps_the_recorded_reply() {
    let Some(cases) = cases() else { return };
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
        let vault = Vault::new(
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
        )
        .await;
        let mut served = served_frame("permissions.revoke", targets.clone(), now, result.clone());
        served["list_after"] =
            served_frame("permissions.list_all", json!({}), now, Ok(served_after));
        emit_served_frame("revoke-local.json", served);
        unrecorded_row(
            &mut table,
            &format!("[{declared}] local targets form"),
            &vault,
        );

        let vault = Vault::new(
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
        )
        .await;
        let mut served = served_frame("permissions.revoke", legacy.clone(), now, result.clone());
        served["list_after"] =
            served_frame("permissions.list_all", json!({}), now, Ok(served_after));
        emit_served_frame("revoke-local-legacy.json", served);
        unrecorded_row(
            &mut table,
            &format!("[{declared}] local legacy form"),
            &vault,
        );
    }
    table.finish("permissions-secret-fleet-v1-pretag/cases.json: revoke_local, list_after_revoke");
}

#[tokio::test]
async fn fleet_not_home_vault_row_and_revoke_through_approvals() {
    let Some(removals) = removals() else { return };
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
        let vault = Vault::new(
            capabilities,
            listing.clone(),
            vec![],
            Some(after.clone()),
            vec![(forwarded.clone(), reply.clone())],
        );
        let fixture = DurableFixture::open_with_machine(vault.clone(), false, Some(VAULT)).await;
        fixture.set_now(now);
        let served_list = check_list(
            &mut table,
            &format!("[{declared}] fleet-not-home permissions.list"),
            &fixture.handler,
            json!({}),
            &listing,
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
        let mut served = served_frame("permissions.list_all", json!({}), now, Ok(served_list));
        served["revoke"] = served_frame("permissions.revoke", targets.clone(), now, result.clone());
        emit_served_frame("non-home-list-and-revoke.json", served);
        unrecorded_row(&mut table, &format!("[{declared}] fleet-not-home"), &vault);

        let vault = Vault::new(
            capabilities,
            listing.clone(),
            vec![],
            Some(after.clone()),
            vec![(forwarded.clone(), reply.clone())],
        );
        let fixture = DurableFixture::open_with_machine(vault.clone(), false, Some(VAULT)).await;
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
        )
        .await;
        let mut served = served_frame("permissions.revoke", legacy.clone(), now, result.clone());
        served["list_after"] =
            served_frame("permissions.list_all", json!({}), now, Ok(served_after));
        emit_served_frame("non-home-revoke-legacy.json", served);
        unrecorded_row(
            &mut table,
            &format!("[{declared}] fleet-not-home legacy form"),
            &vault,
        );
    }
    table.finish("secret-fleet-readers-v1-pretag/removals.json: fleet-not-home");
}
