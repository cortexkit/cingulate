//! The published reader of vault statements against every statement and envelope
//! that this repository has recorded.

use crate::support;
use crate::vault_statements;
use crate::whole_corpus;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cingulate_decode::{FlowInstallSecrets, Refusal, SecretUse, VaultAccess};
use cingulate_statements::{Body, Device, Duration, Envelope, Statement};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const STATEMENTS: [&str; 6] = [
    "ck-secret-use-statement/",
    "ck-secret-local-use-statement/",
    "ck-secret-flow-statement/",
    "ck-secret-flow-credential-statement/",
    "ck-secret-flow-connect-statement/",
    "ck-vault-access-statement/",
];
const ENVELOPES: [&str; 2] = ["ck-secret-use-envelope/v1", "ck-vault-access-envelope/v1"];

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Every statement or envelope of the samples by its exact bytes, with the first
/// place it was found.
#[derive(Default)]
struct Recorded {
    statements: BTreeMap<Vec<u8>, String>,
    envelopes: BTreeMap<Vec<u8>, String>,
}

impl Recorded {
    fn read() -> Self {
        let mut recorded = Self::default();
        let inputs = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/inputs");
        for (root, label) in [(support::corpus(""), "test-vectors"), (inputs, "inputs")] {
            let mut files = Vec::new();
            collect(&root, &mut files);
            files.sort();
            for file in files {
                // The crate itself made these, so they prove nothing about it.
                if file.starts_with(support::corpus(vault_statements::CORPUS)) {
                    continue;
                }
                let Ok(value) = serde_json::from_slice(&fs::read(&file).unwrap()) else {
                    continue;
                };
                let name = file.strip_prefix(&root).unwrap().to_str().unwrap();
                recorded.visit(&value, &format!("{label}/{}", name.replace('\\', "/")));
            }
        }
        recorded
    }

    fn keep(&mut self, value: &Value, bytes: impl FnOnce() -> Vec<u8>, place: &str) {
        let Some(v) = value.get("v").and_then(Value::as_str) else {
            return;
        };
        let found = if STATEMENTS.iter().any(|family| v.starts_with(family)) {
            &mut self.statements
        } else if ENVELOPES.contains(&v) {
            &mut self.envelopes
        } else {
            return;
        };
        found.entry(bytes()).or_insert_with(|| place.to_owned());
    }

    fn visit(&mut self, value: &Value, place: &str) {
        match value {
            Value::Object(members) => {
                self.keep(value, || serde_jcs::to_vec(value).unwrap(), place);
                for (key, member) in members {
                    self.visit(member, &format!("{place}/{key}"));
                }
            }
            Value::Array(entries) => {
                for (i, entry) in entries.iter().enumerate() {
                    self.visit(entry, &format!("{place}/{i}"));
                }
            }
            // Statements stand in the samples as base64url, and some also as
            // JSON text or as an object beside it.
            Value::String(text) => {
                for bytes in [
                    Some(text.clone().into_bytes()),
                    URL_SAFE_NO_PAD.decode(text).ok(),
                ]
                .into_iter()
                .flatten()
                {
                    match serde_json::from_slice::<Value>(&bytes) {
                        Ok(inner) if inner.is_object() || inner.is_array() => {
                            self.keep(&inner, || bytes, place);
                            self.visit(&inner, place);
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

fn collect(folder: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect(&path, files);
        } else {
            files.push(path);
        }
    }
}

/// What Approvals says to a card with this one statement.
fn filed(bytes: &[u8]) -> Result<(), Refusal> {
    let value: Value = serde_json::from_slice(bytes).unwrap();
    let encoded = encode(bytes);
    let entry = json!({"request_id": value["request_id"], "statement_b64url": encoded});
    let v = value["v"].as_str().unwrap();
    if v.starts_with("ck-vault-access-") {
        let card: VaultAccess =
            serde_json::from_value(json!({"statement_b64url": encoded})).unwrap();
        card.deadline_and_digest().map(drop)
    } else if v.starts_with("ck-secret-flow-") {
        // The install card of the automation that the statement names, or of a
        // well-formed one when it names none.
        let identity = value.get("flow").cloned().unwrap_or_else(
            || json!({"flow_id": "daily-fetch", "version": 7, "install_id": "install-A", "code_hash": "0".repeat(64)}),
        );
        let card = json!({"flow_identity": identity, "secrets": [entry]});
        FlowInstallSecrets::decode(card.as_object().unwrap()).map(drop)
    } else {
        let card: SecretUse = serde_json::from_value(json!({"items": [entry]})).unwrap();
        card.statements().map(drop)
    }
}

#[test]
fn recorded_statements_are_read_by_the_crate_exactly_when_approvals_files_them() {
    let recorded = Recorded::read();
    // What Approvals said to each statement before it used the crate, and to the
    // later ones about ports when they were recorded. It keeps the comparison
    // honest now that both sides share a reader.
    let mut before: BTreeMap<String, Value> =
        serde_json::from_str(include_str!("../fixtures/vault-statement-refusals.json")).unwrap();
    // The program-input samples record their filing refusals alongside the statements.
    let program_refusals: Vec<Value> = serde_json::from_str(include_str!(
        "../../../../test-vectors/secret-program-input-v1/refusals.json"
    ))
    .unwrap();
    for case in program_refusals {
        let filing = &case["filing"];
        let encoded = filing["params"]["secret_use"]["items"][0]["statement_b64url"]
            .as_str()
            .unwrap();
        let refusal = &filing["reply"]["error"];
        let old = before.insert(
            sha256(&URL_SAFE_NO_PAD.decode(encoded).unwrap()),
            refusal.clone(),
        );
        assert!(
            old.is_none(),
            "duplicate recorded statement: {}",
            case["case"]
        );
    }
    let mut seen = BTreeSet::new();
    let mut read = BTreeMap::<&str, usize>::new();
    let mut refused = 0;
    for (bytes, place) in &recorded.statements {
        let statement = Statement::decode_b64url(&encode(bytes));
        let answer = filed(bytes);
        assert_eq!(
            statement.is_ok(),
            answer.is_ok(),
            "{place}: {statement:?} {answer:?}"
        );
        let digest = sha256(bytes);
        let expected = before.get(&digest);
        match (&statement, &answer) {
            (Ok(statement), _) => {
                assert_eq!(expected, None, "{place}");
                assert_eq!(statement.bytes(), bytes, "{place}");
                assert_eq!(statement.sha256(), digest, "{place}");
                let family = match statement.body() {
                    Body::AgentSecret(_) => "agent secret",
                    Body::LocalProgram(_) => "local program",
                    Body::FlowSecret(_) => "flow secret",
                    Body::FlowCredential(_) => "flow credential",
                    Body::FlowConnection(_) => "flow connection",
                    Body::VaultAccess(_) => "vault access",
                    other => panic!("{other:?}"),
                };
                *read.entry(family).or_default() += 1;
            }
            (Err(_), Err(refusal)) => {
                refused += 1;
                let expected =
                    expected.unwrap_or_else(|| panic!("unrecorded refusal: {place}: {digest}"));
                assert_eq!(expected["code"], refusal.code, "{place}: {digest}");
                assert_eq!(expected["message"], refusal.message, "{place}: {digest}");
                // The live handler's error does not send the decoder's internal reason.
                if let Some(reason) = expected.get("reason") {
                    assert_eq!(*reason, json!(refusal.reason), "{place}: {digest}");
                }
                seen.insert(digest);
            }
            _ => unreachable!("both sides agree"),
        }
    }
    let recorded_before: BTreeSet<_> = before.into_keys().collect();
    assert_eq!(seen, recorded_before, "every recorded refusal still stands");
    assert_eq!(read.len(), 6, "{read:?}");
    assert!(read.values().sum::<usize>() >= 140, "{read:?}");
    assert!(refused >= 80, "{refused}");
}

/// Envelopes that a sample shows as accepted and that the crate still doesn't
/// build, with its reason.
const ACCEPTED: [(&str, &str); 8] = [
    // A fleet vault of an early release granted a home statement signed under
    // the approval key; since then it answers `mode_changed`, as recorded in
    // `tests/inputs/connect-flow-v2.1/cases.json`.
    (
        "test-vectors/secret-fleet-readers-v1/flow-requests.json/6/calls/2/request/envelope_b64url",
        "device_kind",
    ),
    // The first recordings used a made-up fingerprint of 64 characters, and
    // their SSH statements still had a `purpose`, which readers refuse now.
    (
        "test-vectors/secret-local-use-v1.1/vectors.json/cases/2/approval/envelope/b64url",
        "form",
    ),
    (
        "test-vectors/secret-local-use-v1.1/vectors.json/cases/3/approval/envelope/b64url",
        "form",
    ),
    (
        "test-vectors/secret-local-use-v1/vectors.json/cases/0/approval/envelope/b64url",
        "device_kind",
    ),
    (
        "test-vectors/secret-local-use-v1/vectors.json/cases/1/approval/envelope/b64url",
        "form",
    ),
    (
        "test-vectors/secret-local-use-v1/vectors.json/cases/2/approval/envelope/b64url",
        "form",
    ),
    (
        "test-vectors/secret-local-use-v1/vectors.json/cases/3/approval/envelope/b64url",
        "form",
    ),
    // Made up by this repository: `once` with an end of 0. Approvals leaves the
    // end of a home envelope to the vault, which would refuse it.
    (
        "test-vectors/secret-use-envelope-v1/legacy-envelope-only-answer.json/params/envelope_b64url",
        "differs",
    ),
];

/// Per file, why the crate doesn't build the envelopes that are recorded as
/// refused, that approve a deletion, or whose statement isn't in the samples.
/// `differs` marks an envelope whose end or request id isn't its statement's.
const REFUSED: &[(&str, &[&str])] = &[
    (
        "inputs/connect-flow-v2.1/cases",
        &[
            "device_kind",
            "device_kind",
            "device_kind",
            "device_kind",
            "device_kind",
            "device_kind",
        ],
    ),
    (
        "test-vectors/flow-install-grants-v1/fleet-refusals",
        &["device_kind"],
    ),
    (
        "test-vectors/flow-install-secrets-v1/envelope-extra",
        &["entry_request_id"],
    ),
    (
        "test-vectors/grant-card-alternatives-v1/cases",
        &["device_kind", "differs", "no such statement"],
    ),
    (
        "test-vectors/permissions-secret-fleet-served-v1/inputs/removals",
        &[
            "decision delete",
            "decision delete",
            "decision delete",
            "decision delete",
        ],
    ),
    (
        "test-vectors/secret-fleet-readers-v1.1/approve-envelopes",
        &[
            "device_kind",
            "duration",
            "duration",
            "entry_request_id",
            "mode",
        ],
    ),
    (
        "test-vectors/secret-fleet-readers-v1/approve-envelopes",
        &[
            "device_kind",
            "duration",
            "duration",
            "entry_request_id",
            "mode",
        ],
    ),
    (
        "test-vectors/secret-fleet-readers-v1/removals",
        &[
            "decision delete",
            "decision delete",
            "decision delete",
            "decision delete",
        ],
    ),
    ("test-vectors/secret-local-use-v1.1/vectors", &["duration"]),
    ("test-vectors/secret-local-use-v1/vectors", &["device_kind"]),
    (
        "test-vectors/secret-use-approval-v1/secret-approval-v1",
        &["decision delete", "no such statement"],
    ),
    (
        "test-vectors/secret-use-envelope-v1/fleet-answer-refusals",
        &[
            "device_kind",
            "differs",
            "differs",
            "duration",
            "duration",
            "fingerprint",
        ],
    ),
    (
        "test-vectors/secret-use-envelope-v1/refused-wrong-digest",
        &["no such statement"],
    ),
    (
        "test-vectors/vault-access-approval-vectors-v1/cases",
        &[
            "decision decline",
            "differs",
            "differs",
            "differs",
            "issued_at",
            "issued_at",
            "no such statement",
            "no such statement",
            "no such statement",
        ],
    ),
];

/// Build the recorded envelope again from its statements, duration, fingerprint
/// and time.
fn rebuild(value: &Value, statements: &BTreeMap<String, &Vec<u8>>) -> Result<Envelope, String> {
    if value["decision"] != "allow" {
        return Err(format!("decision {}", value["decision"].as_str().unwrap()));
    }
    let find = |item: &Value| {
        let digest = item["statement_sha256"].as_str().unwrap();
        statements
            .get(digest)
            .map(|bytes| encode(bytes))
            .ok_or_else(|| "no such statement".to_owned())
    };
    let fingerprint = value["device_fingerprint"].as_str().unwrap();
    let device = if fingerprint.len() == 64 {
        Device::ApprovalKey(fingerprint)
    } else {
        Device::Pairing(fingerprint)
    };
    let issued_at_ms = value["issued_at_ms"].as_u64().unwrap();
    if value["v"] == "ck-vault-access-envelope/v1" {
        let statement =
            Statement::decode_b64url(&find(value)?).map_err(|error| error.name().to_owned())?;
        return Envelope::vault_access(&statement, device, issued_at_ms)
            .map_err(|error| error.name().to_owned());
    }
    let items = value["items"].as_array().unwrap();
    let entries = items
        .iter()
        .map(|item| Ok(json!({"request_id": item["request_id"], "statement_b64url": find(item)?})))
        .collect::<Result<Vec<_>, String>>()?;
    let set =
        vault_statements::decode_set(&entries).map_err(|error| error.error.name().to_owned())?;
    let duration = [
        Duration::Once,
        Duration::Hour,
        Duration::Session,
        Duration::Permanent,
        Duration::Version,
    ]
    .into_iter()
    .find(|duration| value["duration"] == duration.as_str())
    .unwrap();
    let all: Vec<_> = (0..items.len()).collect();
    Envelope::secret_use(&set, &all, duration, device, issued_at_ms)
        .map_err(|error| error.name().to_owned())
}

#[test]
fn recorded_envelopes_are_built_again_byte_for_byte() {
    let recorded = Recorded::read();
    let statements: BTreeMap<_, _> = recorded
        .statements
        .keys()
        .map(|bytes| (sha256(bytes), bytes))
        .collect();
    let mut built = BTreeMap::<String, usize>::new();
    let mut not_built = Vec::new();
    for (bytes, place) in &recorded.envelopes {
        let value: Value = serde_json::from_slice(bytes).unwrap();
        match rebuild(&value, &statements) {
            Ok(envelope) if envelope.bytes() == bytes => {
                assert_eq!(envelope.b64url(), encode(bytes), "{place}");
                assert_eq!(envelope.sha256(), sha256(bytes), "{place}");
                *built
                    .entry(value["v"].as_str().unwrap().into())
                    .or_default() += 1;
            }
            Ok(_) => not_built.push((place.clone(), "differs".to_owned())),
            Err(error) => not_built.push((place.clone(), error)),
        }
    }
    let (mut accepted, mut refused) = (Vec::new(), BTreeMap::<_, Vec<_>>::new());
    for (place, error) in &not_built {
        if ACCEPTED.iter().any(|(known, _)| known == place) {
            accepted.push((place.as_str(), error.as_str()));
        } else {
            let file = place.split_once(".json").unwrap().0;
            refused.entry(file).or_default().push(error.as_str());
        }
    }
    accepted.sort_unstable();
    refused
        .values_mut()
        .for_each(|errors| errors.sort_unstable());
    assert_eq!(accepted, ACCEPTED);
    let refused: Vec<_> = refused
        .iter()
        .map(|(file, errors)| (*file, errors.as_slice()))
        .collect();
    assert_eq!(refused, REFUSED);
    assert!(built["ck-secret-use-envelope/v1"] >= 50, "{built:?}");
    assert!(built["ck-vault-access-envelope/v1"] >= 15, "{built:?}");
}

#[test]
fn published_samples_match_the_generator() {
    whole_corpus::check(
        &support::corpus(vault_statements::CORPUS),
        vault_statements::generate(),
    );
}
