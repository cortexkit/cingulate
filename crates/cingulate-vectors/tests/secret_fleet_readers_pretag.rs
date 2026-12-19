//! Replays the vault's pre-tag fleet secret permission samples
//! (`secret-fleet-readers-v1`) through Approvals' real handlers.
//!
//! The samples are not vendored into `test-vectors/` until the vault tags them.
//! They are read from the git-ignored
//! `.cortexkit/internal-docs/contract-ref/secret-fleet-readers-v1-pretag/`
//! directory, or from the directory named by `CK_SECRET_FLEET_READERS_DIR`, and
//! every test here passes without checking anything when they are absent. Each
//! test prints a table of case, what the recording expects, what Approvals did
//! and the verdict; run with `--nocapture` to see it.

mod support;

use std::{fs, path::PathBuf, sync::Arc};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_decode::{SecretUse, SecretUseItem};
use ck_cingulate::{Stamp, UnavailableResolver};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{RouteBindRequest, RouteHandle};
use subc_protocol::{
    scope::{ScopeAttributes, ScopeKind, ScopeStamp},
    BindIdentity, Principal, RouteTarget,
};
use support::Fixture;

/// The vault's computer, which is also the computer Approvals runs on.
const VAULT: &str = "0000000000000000000000000000000a";
const FLEET: &str = "0000000000000000000000000000000f";
/// The paired phone whose consent key signs every answer in the samples.
const PHONE: &str = "00000000000000000000000000000009";
const SAMPLES: &str = "secret-fleet-readers-v1-pretag";
/// Every feature a current phone declares when it reads and answers these cards.
const FEATURES: [&str; 7] = [
    "secret-use-approval",
    "secret-use-envelope",
    "grant-card",
    "grant-card-groups",
    "grant-card-secrets",
    "grant-card-alternatives",
    "grant-card-batch",
];

/// The sample directory, after its files match `SUMS.pretag`, or `None` when the
/// samples are not on this machine.
fn samples() -> Option<PathBuf> {
    let dir = std::env::var_os("CK_SECRET_FLEET_READERS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../.cortexkit/internal-docs/contract-ref")
                .join(SAMPLES)
        });
    let Ok(sums) = fs::read_to_string(dir.join("SUMS.pretag")) else {
        eprintln!("skipped: no {SAMPLES} samples at {}", dir.display());
        return None;
    };
    let mut checked = 0;
    for line in sums.lines().filter(|line| !line.trim().is_empty()) {
        let (sum, name) = line.split_once("  ").expect("SUMS.pretag line");
        let bytes = fs::read(dir.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            format!("{:x}", Sha256::digest(&bytes)),
            sum,
            "{name} does not match SUMS.pretag"
        );
        checked += 1;
    }
    assert_eq!(
        checked, 6,
        "SUMS.pretag lists the five samples and the README"
    );
    Some(dir)
}

fn sample(dir: &std::path::Path, name: &str) -> Value {
    serde_json::from_slice(&fs::read(dir.join(name)).unwrap())
        .unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn decoded(text: &Value) -> Value {
    let bytes = URL_SAFE_NO_PAD
        .decode(text.as_str().expect("base64url member"))
        .expect("unpadded base64url");
    serde_json::from_slice(&bytes).expect("base64url JSON")
}

fn bind(harness: &str, module: &str) -> RouteBindRequest {
    RouteBindRequest::new(
        RouteHandle::detached(1, 1),
        RouteTarget::ManagementSurface {
            module_id: "cingulate".into(),
        },
        BindIdentity::new(harness, "ignored"),
    )
    .with_principal(Principal::Reserved {
        module_id: module.into(),
    })
}

/// The vault's own route, which files grant cards.
fn vault() -> Stamp {
    Stamp::from_bind(&bind("claustrum", "claustrum"))
}

/// The paired phone's route through Connected Devices.
fn phone() -> Stamp {
    Stamp::from_bind(&bind(&format!("fed-phone:{PHONE}"), "callosum"))
}

/// The route that files a `secret_use` card for `statement`: AFT, carrying the
/// daemon-attested scope the statement names. The requester contract admits only
/// AFT and Cerebellum for `secret_use`.
fn statement_filer(statement: &Value) -> Stamp {
    let scope = &statement["scope"];
    let agent = statement["agent_id"].as_str().map(str::to_owned);
    let (kind, attributes) = if scope["kind"] == "worker" {
        (
            ScopeKind::Worker,
            ScopeAttributes::new().with_on_behalf_of_agent(agent),
        )
    } else {
        (ScopeKind::Head, ScopeAttributes::new().with_agent_id(agent))
    };
    let owner = scope["owner"]
        .as_str()
        .and_then(|owner| owner.strip_prefix("reserved:"))
        .expect("reserved scope owner");
    Stamp::from_bind(
        &bind("aft", "aft").with_scope(
            ScopeStamp::new(
                Principal::Reserved {
                    module_id: owner.into(),
                },
                scope["ref"].as_str().expect("scope ref"),
                scope["epoch"].as_u64().expect("scope epoch"),
                kind,
            )
            .with_attributes(attributes)
            .with_owner_authorized(true),
        ),
    )
}

/// A fresh store on the vault's computer, with the clock at the recording's time.
async fn fixture(now_ms: i64) -> Fixture {
    let f = Fixture::open_with_resolver(
        Some(VAULT),
        cingulate_store::CHANGE_LOG_ROWS,
        Arc::new(UnavailableResolver),
    )
    .await;
    f.clock.set(now_ms);
    f
}

fn outcome(result: &Result<Value, Value>) -> String {
    match result {
        Ok(_) => "accepted".into(),
        Err(error) => format!(
            "refused `{}` ({})",
            error["code"].as_str().unwrap_or("?"),
            error["message"].as_str().unwrap_or("")
        ),
    }
}

fn features() -> Value {
    json!(FEATURES)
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

/// The `{record_b64url, payload_b64url}` entries a grant filing carries, in
/// filing order: the batch's records, the alternatives, or the single record.
fn grant_entries(grant: &Value) -> Vec<Value> {
    for key in ["records", "alternatives"] {
        if let Some(entries) = grant[key].as_array() {
            return entries.clone();
        }
    }
    vec![json!({"record_b64url":grant["record_b64url"],"payload_b64url":grant["payload_b64url"]})]
}

/// Problems with how a served card renders one filed record, if any.
fn render_problems(card: &Value, entry: &Value) -> Vec<String> {
    let payload = decoded(&entry["payload_b64url"]);
    let record = decoded(&entry["record_b64url"]);
    let mut problems = vec![];
    let mut check = |what: &str, served: &Value, filed: &Value| {
        if served != filed {
            problems.push(format!("{what}: served {served}, filed {filed}"));
        }
    };
    check("record.fleet_id", &record["fleet_id"], &json!(FLEET));
    check(
        "expert.grant_id",
        &card["expert"]["grant_id"],
        &payload["grant_id"],
    );
    check(
        "expert.issuer",
        &card["expert"]["issuer"],
        &payload["issuer"],
    );
    check("decision", &card["decision"], &payload["decision"]);
    check(
        "expires_at_ms",
        &card["expires_at_ms"],
        &payload["expires_at_ms"],
    );
    let computers: Vec<_> = card["computers"]
        .as_array()
        .map(|list| list.iter().map(|c| c["machine_id"].clone()).collect())
        .unwrap_or_default();
    check("computers", &json!(computers), &payload["computers"]);
    let rows = card["rows"].as_array().cloned().unwrap_or_default();
    let filed = payload["rows"].as_array().cloned().unwrap_or_default();
    check("rows.len", &json!(rows.len()), &json!(filed.len()));
    for (i, (row, raw)) in rows.iter().zip(&filed).enumerate() {
        check(
            &format!("rows[{i}].holder.id"),
            &row["holder"]["id"],
            &raw["holder"]["agent_id"],
        );
        check(
            &format!("rows[{i}].subject.id"),
            &row["subject"]["id"],
            &raw["subject"]["id"],
        );
    }
    problems
}

#[tokio::test]
async fn switch_cards_file_from_the_vault_and_render_every_record() {
    let Some(dir) = samples() else { return };
    let mut table = Table::default();
    for case in sample(&dir, "switch-cards.json").as_array().unwrap() {
        let name = case["case"].as_str().unwrap();
        assert_eq!(case["method"], "consent.request", "{name}");
        let params = &case["params"];
        let entries = grant_entries(&params["grant"]);
        let filed_at = entries
            .iter()
            .map(|entry| {
                decoded(&entry["record_b64url"])["issued_at_ms"]
                    .as_i64()
                    .unwrap()
            })
            .max()
            .unwrap();
        let f = fixture(filed_at).await;
        let filed = f.call(&vault(), "consent.request", params.clone()).await;
        let accepted = filed.is_ok();
        table.row(
            format!("{name}: consent.request from reserved:claustrum"),
            "accepted",
            outcome(&filed),
            (!accepted).then(|| format!("filing {}", outcome(&filed))),
        );
        let Ok(filed) = filed else { continue };
        let id = filed["elicitation_id"].as_str().unwrap();
        let get = f
            .call(
                &phone(),
                "consent.get",
                json!({"elicitationId":id,"clientFeatures":features()}),
            )
            .await;
        let Ok(card) = get else {
            table.row(
                format!("{name}: phone consent.get"),
                "served",
                outcome(&get),
                Some(format!("consent.get {}", outcome(&get))),
            );
            continue;
        };
        // A batch serves `grant.records[].card`; a single record serves `grant.card`.
        let served: Vec<Value> = match card["grant"]["records"].as_array() {
            Some(records) => records.clone(),
            None => vec![card["grant"].clone()],
        };
        let mut problems = vec![];
        if served.len() != entries.len() {
            problems.push(format!(
                "served {} records, filed {}",
                served.len(),
                entries.len()
            ));
        }
        for (i, (item, entry)) in served.iter().zip(&entries).enumerate() {
            if params["grant"].get("records").is_some()
                && item["record_b64url"] != entry["record_b64url"]
            {
                problems.push(format!("records[{i}].record_b64url changed"));
            }
            problems.extend(
                render_problems(&item["card"], entry)
                    .into_iter()
                    .map(|p| format!("records[{i}] {p}")),
            );
        }
        for (field, want) in [("default", "decline"), ("onExpiry", "deny")] {
            if card[field] != want {
                problems.push(format!("{field} is {}", card[field]));
            }
        }
        let options: Vec<_> = card["options"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["id"].as_str().unwrap().to_owned())
            .collect();
        let rows: usize = served
            .iter()
            .map(|item| item["card"]["rows"].as_array().map_or(0, Vec::len))
            .sum();
        table.row(
            format!("{name}: served to the phone"),
            format!("{} record(s) rendered, default decline", entries.len()),
            format!(
                "{} record(s), {rows} row(s), options {options:?}, title {}",
                served.len(),
                card["title"]
            ),
            (!problems.is_empty()).then(|| problems.join("; ")),
        );
        let answers: Vec<_> = case
            .as_object()
            .unwrap()
            .keys()
            .filter(|key| !matches!(key.as_str(), "case" | "method" | "params"))
            .collect();
        table.row(
            format!("{name}: recorded answers"),
            "none recorded",
            if answers.is_empty() {
                "nothing to answer".to_owned()
            } else {
                format!("unreplayed members {answers:?}")
            },
            (!answers.is_empty()).then(|| format!("unexpected members {answers:?}")),
        );
    }
    table.finish("switch-cards.json");
}

/// The phone's `consent.answer` params that produce the recorded feed record:
/// the same choice, the same envelope and signature for a local choice, and the
/// same record signature for a record-backed choice.
fn answer_params(id: &str, card: &Value, recorded: &Value) -> Value {
    let choice = &recorded["answered_choice_id"];
    let mut params = json!({"elicitationId":id,"clientFeatures":features(),"choiceId":choice});
    if let Some(envelope) = recorded["secret_use_envelope_b64url"].as_str() {
        params["envelope_b64url"] = json!(envelope);
        params["signature_b64url"] = recorded["secret_use_signature_b64url"].clone();
        if card["kind"] == "grant" {
            // A local choice on a grant card also restates the answer, as the
            // phone contract requires; the duration is the phone's choice.
            let items: Vec<_> = decoded(&json!(envelope))["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|item| json!({"request_id":item["request_id"],"decision":"allow"}))
                .collect();
            let bytes = URL_SAFE_NO_PAD.decode(envelope).unwrap();
            params["secretUseAnswer"] = json!({
                "decision":"allow","duration":choice,"items":items,
                "envelope_sha256":format!("{:x}", Sha256::digest(bytes)),
            });
        }
    }
    if let Some(container) = recorded.get("grant_container_b64url") {
        let container = decoded(container);
        params["grantSignatures"] = json!([{
            "grant_id":container["record"]["id"],
            "signer":container["signer"]["fingerprint"],
            "signature_b64url":container["signature"],
        }]);
    }
    params
}

/// When the vault filed the card: the envelope's issue time, or else the
/// first record's.
fn card_filed_at(card: &Value, recorded: &Value) -> i64 {
    if let Some(envelope) = recorded.get("secret_use_envelope_b64url") {
        return decoded(envelope)["issued_at_ms"].as_i64().unwrap();
    }
    let entries = grant_entries(&card["grant"]);
    decoded(&entries[0]["record_b64url"])["issued_at_ms"]
        .as_i64()
        .unwrap()
}

/// Members of the recorded feed record that Approvals' own feed record and
/// requester read do not reproduce exactly. The elicitation id is Approvals' own.
fn feed_problems(recorded: &Value, feed: &Value, read: &Value) -> Vec<String> {
    let mut problems = vec![];
    for (key, want) in recorded.as_object().unwrap() {
        if key == "elicitation_id" {
            continue;
        }
        for (source, served) in [("consent.answers", feed), ("consent.get", read)] {
            let got = served.get(key).unwrap_or(&Value::Null);
            if got == want {
                continue;
            }
            let decoded_equal =
                key.ends_with("_b64url") && got.is_string() && decoded(got) == decoded(want);
            problems.push(format!(
                "{source} `{key}` {}",
                if decoded_equal {
                    "differs in bytes but decodes to the recorded JSON".to_owned()
                } else {
                    format!("is {got}, recorded {want}")
                }
            ));
        }
    }
    problems
}

#[tokio::test]
async fn card_answers_replay_through_the_phone_route() {
    let Some(dir) = samples() else { return };
    let mut table = Table::default();
    for case in sample(&dir, "card-answers.json").as_array().unwrap() {
        let name = case["case"].as_str().unwrap();
        let card = &case["card"];
        let recorded = &case["answer"];
        let after = &case["after"];
        // The vault treats a feed answer as void when it files a fresh card for
        // the same request; otherwise the answer stands.
        let vault_answer = after["fresh_card"] == false;
        let f = fixture(card_filed_at(card, recorded)).await;
        let filer = if card["kind"] == "secret_use" {
            statement_filer(&decoded(
                &card["secret_use"]["items"][0]["statement_b64url"],
            ))
        } else {
            vault()
        };
        let route = if card["kind"] == "secret_use" {
            "reserved:aft (statement scope)"
        } else {
            "reserved:claustrum"
        };
        let filed = f.call(&filer, "consent.request", card.clone()).await;
        // Open contract questions for a worker's local-only `secret_use` card:
        // the samples say the vault filed it, but the requester contract admits
        // only AFT and Cerebellum for `secret_use`; and the recorded body carries
        // a `dedup_key`, which Approvals' closed `{kind, secret_use}` body
        // refuses. Both are reported until the vault owner settles them.
        let mut causes = vec![];
        if card["kind"] == "secret_use" {
            let from_vault = fixture(card_filed_at(card, recorded))
                .await
                .call(&vault(), "consent.request", card.clone())
                .await;
            if from_vault.as_ref().err().map(|e| &e["code"])
                == Some(&json!("elicitation_requester_refused"))
            {
                causes.push(
                    "the recording says the vault filed it, but Approvals refuses `secret_use` \
                     from reserved:claustrum with `elicitation_requester_refused` (AFT or \
                     Cerebellum only)"
                        .to_owned(),
                );
            }
            table.row(
                format!("{name}: consent.request from reserved:claustrum"),
                "accepted (the recording says the vault filed it)",
                outcome(&from_vault),
                from_vault
                    .is_err()
                    .then(|| format!("vault route {}", outcome(&from_vault))),
            );
            let extras: Vec<String> = card
                .as_object()
                .unwrap()
                .keys()
                .filter(|key| !matches!(key.as_str(), "kind" | "secret_use"))
                .cloned()
                .collect();
            if filed.is_err() && !extras.is_empty() {
                let closed = json!({"kind":card["kind"],"secret_use":card["secret_use"]});
                let without = fixture(card_filed_at(card, recorded))
                    .await
                    .call(&filer, "consent.request", closed)
                    .await;
                causes.push(format!(
                    "the recorded body carries {extras:?}, which Approvals' closed \
                     `{{kind, secret_use}}` body refuses; without them the card is {}",
                    outcome(&without)
                ));
            }
        }
        table.row(
            format!("{name}: consent.request from {route}"),
            "accepted",
            outcome(&filed),
            filed.is_err().then(|| {
                let mut problem = format!("filing {}", outcome(&filed));
                for cause in &causes {
                    problem.push_str("; ");
                    problem.push_str(cause);
                }
                problem
            }),
        );
        let Ok(filed) = filed else { continue };
        let id = filed["elicitation_id"].as_str().unwrap();
        let params = answer_params(id, card, recorded);
        let answered = f.call(&phone(), "consent.answer", params).await;
        let expected = if vault_answer {
            format!(
                "accepted; vault: use `{}`, card open {}",
                after["use"], after["card_open"]
            )
        } else {
            format!(
                "vault voids it and files a fresh card (`{}`); Approvals may accept what it cannot check",
                after["use"]
            )
        };
        let actual = match &answered {
            Ok(reply) if reply["ok"] == true => "accepted".to_owned(),
            Ok(reply) => format!("not ok: {reply}"),
            Err(_) => outcome(&answered),
        };
        let mut problems = vec![];
        match &answered {
            Ok(reply) if reply["ok"] == true => {
                let feed = f.ok(&filer, "consent.answers", json!({"since":0})).await;
                let feed = feed["records"]
                    .as_array()
                    .and_then(|records| records.iter().find(|r| r["elicitation_id"] == id))
                    .cloned()
                    .unwrap_or(Value::Null);
                let read = f
                    .ok(&filer, "consent.get", json!({"elicitation_id":id}))
                    .await;
                problems.extend(feed_problems(recorded, &feed, &read));
            }
            Ok(reply) => problems.push(format!("answer not ok: {reply}")),
            Err(error) => {
                if vault_answer {
                    problems.push(format!("answer {}", outcome(&answered)));
                } else if error["code"] != "elicitation_invalid_answer" {
                    problems.push(format!("unexpected refusal {}", outcome(&answered)));
                }
                let state = f.stored_record(id).state;
                if state != cingulate_store::State::Pending {
                    problems.push(format!("refused answer left the card {state:?}"));
                }
            }
        }
        table.row(
            format!(
                "{name}: phone consent.answer `{}`",
                recorded["answered_choice_id"]
            ),
            expected,
            actual,
            (!problems.is_empty()).then(|| problems.join("; ")),
        );
    }
    table.finish("card-answers.json");
}

/// How a recorded `secret.approve` reply judged its envelope.
enum VaultVerdict {
    Granted,
    /// Refused for a reason Approvals can check from the card and envelope alone.
    Visible(String),
    /// Refused on state Approvals cannot see: the signature itself, the fleet key
    /// book, or the pairing's history.
    Outside(String),
}

fn vault_verdict(reply: &Value) -> VaultVerdict {
    let codes: Vec<String> = if let Some(code) = reply["error"]["code"].as_str() {
        vec![code.to_owned()]
    } else {
        reply["results"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|result| result["outcome"] != "granted")
            .map(|result| result["code"].as_str().unwrap().to_owned())
            .collect()
    };
    let Some(code) = codes.first().cloned() else {
        return VaultVerdict::Granted;
    };
    assert!(codes.iter().all(|c| *c == code), "mixed codes {codes:?}");
    match code.as_str() {
        "approval_invalid" | "approval_key_unknown" | "pairing_revoked" => {
            VaultVerdict::Outside(code)
        }
        "mode_unsupported" | "wrong_computer" | "mode_changed" | "mixed_mode" => {
            VaultVerdict::Visible(code)
        }
        other => panic!("unclassified vault refusal {other}"),
    }
}

#[tokio::test]
async fn approve_envelopes_agree_with_the_fleet_envelope_checks() {
    let Some(dir) = samples() else { return };
    let mut table = Table::default();
    for case in sample(&dir, "approve-envelopes.json").as_array().unwrap() {
        let name = case["case"].as_str().unwrap();
        assert_eq!(case["call"]["method"], "secret.approve", "{name}");
        let params = &case["call"]["params"];
        let envelope = params["envelope_b64url"].as_str().unwrap();
        let signature = params["signature_b64url"].as_str().unwrap();
        let statements: Vec<Value> = case["statements_b64url"]
            .as_array()
            .unwrap()
            .iter()
            .map(decoded)
            .collect();
        let items: Vec<SecretUseItem> = case["statements_b64url"]
            .as_array()
            .unwrap()
            .iter()
            .zip(&statements)
            .map(|(encoded, statement)| SecretUseItem {
                request_id: statement["request_id"].as_str().unwrap().to_owned(),
                statement_b64url: encoded.as_str().unwrap().to_owned(),
            })
            .collect();
        let verdict = vault_verdict(&case["call"]["reply"]);
        let (expected, accept) = match &verdict {
            VaultVerdict::Granted => ("vault granted: accept".to_owned(), true),
            VaultVerdict::Visible(code) => (
                format!("vault refused `{code}`: refuse `elicitation_invalid_answer`"),
                false,
            ),
            VaultVerdict::Outside(code) => (
                format!("vault refused `{code}`: outside Approvals' checks, accept"),
                true,
            ),
        };
        let judge = |result: &Result<(), (String, String)>| -> Option<String> {
            match (result, accept) {
                (Ok(()), true) => None,
                (Err((code, _)), false) if code == "elicitation_invalid_answer" => None,
                (Ok(()), false) => Some("Approvals accepted an envelope the vault refuses".into()),
                (Err((code, message)), _) => Some(format!("refused `{code}` ({message})")),
            }
        };
        let show = |result: &Result<(), (String, String)>| match result {
            Ok(()) => "accepted".to_owned(),
            Err((code, message)) => format!("refused `{code}` ({message})"),
        };

        // The envelope checks themselves, which need no filed card.
        let checked = SecretUse {
            items: items.clone(),
        }
        .answer_with_signature("allow", Some(PHONE), Some(envelope), Some(signature))
        .map(|_| ())
        .map_err(|refusal| (refusal.code.to_owned(), refusal.message));
        table.row(
            format!("{name}: envelope checks"),
            expected.clone(),
            show(&checked),
            judge(&checked),
        );

        // The same envelope through the real handlers: the statements filed as a
        // `secret_use` card, then answered on the phone's route.
        let issued = decoded(&json!(envelope))["issued_at_ms"].as_i64().unwrap();
        let f = fixture(issued).await;
        let filing = json!({"kind":"secret_use","secret_use":{"items":items.iter().map(|item| json!({
            "request_id":item.request_id,"statement_b64url":item.statement_b64url
        })).collect::<Vec<_>>()}});
        let filed = f
            .call(&statement_filer(&statements[0]), "consent.request", filing)
            .await;
        let Ok(filed) = filed else {
            table.row(
                format!("{name}: consent.request + phone consent.answer"),
                expected,
                format!("filing {}", outcome(&filed)),
                // The vault filed these statements itself before judging the
                // envelope, so Approvals refusing the filing is a mismatch even
                // where the vault later refuses the envelope.
                Some(format!("filing {}", outcome(&filed))),
            );
            continue;
        };
        let id = filed["elicitation_id"].as_str().unwrap();
        let answered = f
            .call(
                &phone(),
                "consent.answer",
                json!({"elicitationId":id,"choiceId":"allow","clientFeatures":features(),
                    "envelope_b64url":envelope,"signature_b64url":signature}),
            )
            .await
            .map(|_| ())
            .map_err(|error| {
                (
                    error["code"].as_str().unwrap_or_default().to_owned(),
                    error["message"].as_str().unwrap_or_default().to_owned(),
                )
            });
        table.row(
            format!("{name}: consent.request + phone consent.answer"),
            expected,
            show(&answered),
            judge(&answered),
        );
    }
    table.finish("approve-envelopes.json");
}

fn methods(value: &Value, found: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            if let Some(method) = map.get("method").and_then(Value::as_str) {
                let op = map
                    .get("params")
                    .and_then(|params| params.get("op"))
                    .and_then(Value::as_str);
                found.push(op.map_or_else(|| method.to_owned(), |op| format!("{method} {op}")));
            }
            map.values().for_each(|v| methods(v, found));
        }
        Value::Array(items) => items.iter().for_each(|v| methods(v, found)),
        _ => {}
    }
}

/// Neither file records a call on Approvals' routes. Flow requests are the
/// vault's replies to Automations, which files any `flow_install` card itself;
/// removals use the vault's own phone, Desktop and signed admin routes, and its
/// `fleet-revoke/v1` records go to Connected Devices. A new recording that adds
/// an Approvals call fails here, so it gets a replay.
#[test]
fn flow_requests_and_removals_record_no_approvals_call() {
    let Some(dir) = samples() else { return };
    let mut table = Table::default();
    for (file, allowed) in [
        (
            "flow-requests.json",
            &["secret.request_flow_approval", "secret.approve"][..],
        ),
        (
            "removals.json",
            &[
                "secret.revoke_grant",
                "secret.delete",
                "operator.op admin.secret_revoke_grant",
                "admin.op permissions.list",
                "admin.op permissions.revoke",
                "admin.op admin.secret_delete",
            ][..],
        ),
    ] {
        let mut found = vec![];
        methods(&sample(&dir, file), &mut found);
        found.sort();
        found.dedup();
        let approvals: Vec<_> = found
            .iter()
            .filter(|method| !allowed.contains(&method.as_str()))
            .cloned()
            .collect();
        table.row(
            file,
            "vault calls only",
            format!("{found:?}"),
            (!approvals.is_empty()).then(|| format!("unreplayed calls {approvals:?}")),
        );
    }
    table.finish("flow-requests.json and removals.json");
}
