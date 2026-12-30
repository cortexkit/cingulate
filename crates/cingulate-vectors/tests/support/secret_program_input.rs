//! Record the program-password card through the real request and answer handler.
use std::{collections::BTreeMap, sync::Arc};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cingulate_statements::{Body, LocalProgram, Statement};
use ck_cingulate::{PermissionsCallError, PermissionsCatalog, PermissionsRuntime};
use serde_json::{json, Value};

use crate::{
    secret_use::{encoded, filer, DEVICE, NOW},
    secret_use_envelope::{
        answer_for_duration, capture, computer_fingerprint, fleet_signature, local_desktop,
        local_fleet_statement, machine_id, operator, paired_desktop, statement_filing, vault,
        vault_filing, vault_fixture,
    },
    support::Fixture,
};

pub const CORPUS: &str = "secret-program-input-v1";
const FEATURE: &str = "secret-program-input";
const WINDOW: i64 = 600_000;

fn features(new: bool) -> Value {
    let mut features = vec!["secret-use-approval", "secret-use-envelope"];
    features.extend(new.then_some(FEATURE));
    json!(features)
}

fn statement() -> Value {
    let mut statement = local_fleet_statement();
    let members = statement.as_object_mut().unwrap();
    members.remove("target");
    members.remove("command");
    statement["program"] = json!("file");
    statement["use"] = json!("program_input");
    statement["agent_id"] = json!("agent-A");
    statement["secret"]["name"] = json!("restic-repo");
    statement["secret"]["kind"] = json!("agent_api_key");
    statement["run"] = json!({
        "path":"/opt/homebrew/bin/restic",
        "file":"/opt/homebrew/Cellar/restic/0.20.0/bin/restic",
        "sha256":"ab".repeat(32),
        "args":["backup", "/home/alice", "", "garden notes", r#"say "hi"\now"#, "שלום"]
    });
    statement["workdir"] = json!("/home/alice");
    statement["purpose"] = json!("Back up the garden notebook.");
    statement["expects"] = json!("A new snapshot.");
    statement["undoable"] = json!("unknown");
    statement["request_expires_at_ms"] = json!(NOW + WINDOW);
    statement
}

fn v1(mut statement: Value) -> Value {
    statement.as_object_mut().unwrap().remove("mode");
    statement["v"] = json!("ck-secret-local-use-statement/v1");
    statement
}

struct Studio;

#[async_trait]
impl PermissionsRuntime for Studio {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        Err("not needed for a program-input card".into())
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        _: Value,
    ) -> Result<Value, PermissionsCallError> {
        assert_eq!(module, "callosum");
        if method == "callosum.computers_read" {
            return Ok(json!({"self":{
                "machine_id":machine_id(), "fingerprint":computer_fingerprint(), "name":"Studio"
            }, "computers":[]}));
        }
        Err(PermissionsCallError::Refused("unknown_method".into()))
    }
}

async fn fixture() -> Fixture {
    let fixture = vault_fixture().await;
    fixture.handler.set_permissions_runtime(Arc::new(Studio));
    fixture
}

async fn valid_statements() -> Value {
    let linked = statement();
    let mut plain = statement();
    plain["run"].as_object_mut().unwrap().remove("file");
    plain["run"]["args"] = json!([]);
    let mut windows = plain.clone();
    windows["run"]["path"] = json!(r"C:\Tools/restic.exe");
    windows["workdir"] = json!(r"C:\Users\Alice");
    windows["run"]["args"] = json!([r"C:\Garden Notes", r"C:\Users\Alice"]);
    let mut cases = Vec::new();
    for (name, statement, lines) in [
        (
            "fleet-resolved",
            linked,
            vec![
                "backup",
                "/home/alice",
                r#""""#,
                r#""garden notes""#,
                r#""say \"hi\"\\now""#,
                "שלום",
            ],
        ),
        ("fleet-without-arguments", plain, vec![]),
        (
            "home-windows",
            v1(windows),
            vec![r#""C:\\Garden Notes""#, r"C:\Users\Alice"],
        ),
    ] {
        let b64url = encoded(&statement);
        let read = Statement::decode_b64url(b64url.as_str().unwrap()).unwrap();
        let Body::LocalProgram(body) = read.body() else {
            panic!("expected a local use")
        };
        let LocalProgram::File { run, .. } = &body.program else {
            panic!("expected a file program")
        };
        assert_eq!(run.argument_lines(), lines);
        let f = fixture().await;
        let filing = if read.is_fleet() {
            capture(&f, &vault(), "consent.request", vault_filing(&statement)).await
        } else {
            capture(
                &f,
                &filer("aft", Some("agent-A")),
                "consent.request",
                statement_filing(&statement),
            )
            .await
        };
        assert!(
            filing["reply"]["result"]["elicitation_id"].is_string(),
            "{name}: {filing}"
        );
        cases.push(json!({"case":name,"statement":statement,"b64url":b64url,"argumentLines":lines,"filing":filing}));
    }
    json!(cases)
}

async fn invalid_statements() -> Value {
    let f = fixture().await;
    let base = statement();
    let mut cases = Vec::new();
    for (name, member, value) in [
        ("unknown-run-member", "/run/version", json!(1)),
        ("missing-run", "/run", Value::Null),
        ("null-file", "/run/file", Value::Null),
        ("relative-path", "/run/path", json!("bin/restic")),
        ("empty-path", "/run/path", json!("")),
        (
            "overlong-file",
            "/run/file",
            json!(format!("/{}", "a".repeat(1024))),
        ),
        ("current-folder-part", "/workdir", json!("/home/./alice")),
        (
            "parent-folder-part",
            "/run/path",
            json!(r"C:\bin/../restic.exe"),
        ),
        ("same-file", "/run/file", base["run"]["path"].clone()),
        ("short-checksum", "/run/sha256", json!("a".repeat(63))),
        ("uppercase-checksum", "/run/sha256", json!("AB".repeat(32))),
        ("too-many-arguments", "/run/args", json!(vec![""; 65])),
        (
            "overlong-arguments",
            "/run/args",
            json!(["é".repeat(1024), "b"]),
        ),
        ("control-in-path", "/run/path", json!("/bin/restic\n")),
        (
            "direction-mark-in-file",
            "/run/file",
            json!("/bin/restic\u{202e}"),
        ),
        (
            "zero-width-in-folder",
            "/workdir",
            json!("/home/al\u{200d}ice"),
        ),
        (
            "unusual-space-in-argument",
            "/run/args",
            json!(["garden\u{00a0}notes"]),
        ),
        ("wrong-secret-kind", "/secret/kind", json!("local_program")),
        ("wrong-use", "/use", json!("sudo_password")),
        ("other-kind-of-asker", "/scope/kind", json!("ephemeral")),
        ("command-present", "/command", json!("restic backup")),
        ("target-present", "/target", json!({"user":"alice"})),
        ("key-present", "/key", Value::Null),
        ("empty-purpose", "/purpose", json!("")),
        ("missing-expects", "/expects", Value::Null),
        ("unknown-undoable", "/undoable", json!("later")),
        ("lasting-duration", "/durations", json!(["once", "hour"])),
    ] {
        let (parent, key) = member.rsplit_once('/').unwrap();
        let mut bad = base.clone();
        if matches!(name, "missing-run" | "missing-expects") {
            bad.pointer_mut(parent)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove(key);
        } else {
            bad.pointer_mut(parent).unwrap()[key] = value;
        }
        let error = Statement::decode_b64url(encoded(&bad).as_str().unwrap()).unwrap_err();
        let refusal = capture(&f, &vault(), "consent.request", vault_filing(&bad)).await;
        assert_eq!(
            refusal["reply"]["error"]["code"], "elicitation_invalid_request",
            "{name}: {refusal}"
        );
        assert!(f.rows()[0].is_empty(), "{name} filed a card");
        cases.push(json!({"case":name,"statement":bad,"readerError":error.name(),"memberProblem":error.to_string(),"filing":refusal}));
    }
    json!(cases)
}

fn result(call: &Value) -> &Value {
    call["reply"]
        .get("result")
        .unwrap_or_else(|| panic!("expected a result: {call}"))
}

fn allow(route: &str, id: &str, statement: &Value) -> Value {
    let mut params = if route == "local-desktop" {
        json!({"elicitationId":id,"choiceId":"allow"})
    } else {
        answer_for_duration(id, &statement_filing(statement), "once", true)
    };
    params["clientFeatures"] = features(true);
    params
}

async fn card(route: &str) -> Value {
    let app = match route {
        "paired-phone" => operator(),
        "paired-desktop" => paired_desktop(DEVICE),
        "local-desktop" => local_desktop(),
        _ => unreachable!(),
    };
    let f = fixture().await;
    let statement = statement();
    let file = capture(&f, &vault(), "consent.request", vault_filing(&statement)).await;
    let id = result(&file)["elicitation_id"].as_str().unwrap();
    let get = |new| json!({"elicitationId":id,"clientFeatures":features(new)});
    let list_old = capture(
        &f,
        &app,
        "consent.list_pending",
        json!({"clientFeatures":features(false)}),
    )
    .await;
    let read_old = capture(&f, &app, "consent.get", get(false)).await;
    let yes = allow(route, id, &statement);
    let mut old = yes.clone();
    old["clientFeatures"] = features(false);
    let refused = capture(&f, &app, "consent.answer", old).await;
    let error = &refused["reply"]["error"];
    assert_eq!(error["code"], "elicitation_invalid_choice", "{refused}");
    assert!(error["message"].as_str().unwrap().contains(FEATURE));
    let read = capture(&f, &app, "consent.get", get(true)).await;
    assert_eq!(result(&read)["state"], "pending");
    assert_eq!(result(&read), result(&read_old));
    assert_eq!(result(&read)["default"], "decline");
    assert_eq!(result(&read)["onExpiry"], "deny");
    let list = capture(
        &f,
        &app,
        "consent.list_pending",
        json!({"clientFeatures":features(true)}),
    )
    .await;
    assert_eq!(result(&list)["records"], result(&list_old)["records"]);
    assert_eq!(result(&list)["records"].as_array().unwrap().len(), 1);

    if let Some(envelope) = yes["envelope_b64url"].as_str() {
        let body: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(envelope).unwrap()).unwrap();
        assert_eq!(body["grant_expires_at_ms"], NOW + WINDOW);
        assert_eq!(body["issued_at_ms"], NOW);
    }
    let answer = capture(&f, &app, "consent.answer", yes).await;
    assert_eq!(result(&answer)["ok"], true, "{answer}");
    let requester_get = capture(&f, &vault(), "consent.get", json!({"elicitation_id":id})).await;
    let owner = result(&requester_get);
    assert_eq!(owner["answered_choice_id"], "allow");
    if route == "local-desktop" {
        assert!(owner["secret_use_answer"].is_null());
    } else {
        assert_eq!(owner["secret_use_answer"]["duration"], "once");
        assert_eq!(owner["secret_use_answer"]["items"][0]["decision"], "allow");
    }
    let history = capture(&f, &app, "consent.history", json!({})).await;
    let entry = &result(&history)["entries"][0];
    assert_eq!(entry["details"][0]["value"], "Used by restic on Studio");
    assert_eq!(entry["details"][1]["value"], statement["run"]["path"]);
    assert_eq!(
        entry["details"][2],
        json!({"label":"Actual program file","value":statement["run"]["file"]})
    );
    assert_eq!(
        entry["details"][3]["value"],
        "backup\n/home/alice\n\"\"\n\"garden notes\"\n\"say \\\"hi\\\"\\\\now\"\nשלום"
    );
    assert_eq!(
        entry["details"][4],
        json!({"label":"Folder","value":"/home/alice"})
    );
    assert!(entry["words"].is_object(), "{entry}");
    assert!(!entry
        .to_string()
        .contains(statement["run"]["sha256"].as_str().unwrap()));

    let mut second = statement.clone();
    second["request_id"] = json!("01HF7YAT00000000000000000Z");
    second["run"]["args"] = json!([]);
    let second_id = f.request(&vault(), vault_filing(&second)).await;
    let decline = capture(
        &f,
        &app,
        "consent.answer",
        json!({
            "elicitationId":second_id,"choiceId":"decline","clientFeatures":features(false)
        }),
    )
    .await;
    assert_eq!(result(&decline)["ok"], true);
    let decline_history = capture(&f, &app, "consent.history", json!({"limit":1})).await;
    let declined = &result(&decline_history)["entries"][0];
    assert_eq!(declined["choice"]["answer"], "Not allowed");
    assert_eq!(declined["details"][3]["value"], "none");
    assert!(declined["words"].is_object(), "{declined}");
    json!({"file":file,"list":list,"listOld":list_old,"get":read,"getOld":read_old,
        "allowOld":refused,"answer":answer,"requesterGet":requester_get,"history":history,
        "declineOld":decline,"declineHistory":decline_history})
}

/// The stored sentence has the computer's name in it, because a version that doesn't know
/// this kind of row shows the sentence as it stands. A vault that shares no permissions
/// writes version 1, which names its computer in the same member.
pub async fn stored_history_names_the_computer() {
    for statement in [statement(), v1(statement())] {
        for choice in ["allow", "decline"] {
            let f = fixture().await;
            let id = if statement.get("mode").is_some() {
                f.request(&vault(), vault_filing(&statement)).await
            } else {
                f.request(&filer("aft", Some("agent-A")), statement_filing(&statement))
                    .await
            };
            let app = local_desktop();
            f.ok(
                &app,
                "consent.answer",
                json!({"elicitationId":id,"choiceId":choice,"clientFeatures":features(true)}),
            )
            .await;
            assert_eq!(
                f.history_entry(&id)["details"][0]["value"],
                "Used by restic on Studio",
                "{choice} {}",
                statement["v"]
            );
        }
    }
}

/// File programs follow the same requester, resending and expiry rules as sudo.
pub async fn authority_and_lifecycle() {
    let f = fixture().await;
    let home = v1(statement());
    let fleet = statement();
    let agent = Some("agent-A");
    for (sender, filing) in [
        (vault(), vault_filing(&home)),
        (filer("aft", agent), statement_filing(&fleet)),
        (filer("cerebellum", agent), statement_filing(&home)),
        (filer("prefrontal", agent), statement_filing(&home)),
        (filer("aft", Some("agent-B")), statement_filing(&home)),
        (filer("aft", agent), vault_filing(&home)),
        (local_desktop(), statement_filing(&home)),
    ] {
        assert!(f.call(&sender, "consent.request", filing).await.is_err());
        assert!(f.rows()[0].is_empty());
    }

    let source = vault();
    let filing = vault_filing(&fleet);
    let id = f.request(&source, filing.clone()).await;
    assert_eq!(f.request(&source, filing.clone()).await, id);
    let keyed = f
        .ok(
            &source,
            "consent.get",
            json!({"dedup_key":fleet["request_id"]}),
        )
        .await;
    assert_eq!(keyed["elicitation_id"], id);
    let mut changed = fleet.clone();
    changed["run"]["args"] = json!(["forget"]);
    assert!(f
        .call(&source, "consent.request", vault_filing(&changed))
        .await
        .is_err());
    f.ok(&source, "consent.withdraw", json!({"elicitation_id":id}))
        .await;
    let replacement = f.request(&source, filing).await;
    assert_ne!(replacement, id);
    let withdrawn = f
        .ok(&source, "consent.get", json!({"elicitation_id":id}))
        .await;
    assert_eq!(withdrawn["state"], "withdrawn");

    let mut invalid_envelope = allow("paired-phone", &replacement, &fleet);
    let bytes = URL_SAFE_NO_PAD
        .decode(invalid_envelope["envelope_b64url"].as_str().unwrap())
        .unwrap();
    let mut decoded: Value = serde_json::from_slice(&bytes).unwrap();
    decoded["grant_expires_at_ms"] = json!(NOW + WINDOW - 1);
    invalid_envelope["envelope_b64url"] = encoded(&decoded);
    invalid_envelope["signature_b64url"] = fleet_signature(&invalid_envelope["envelope_b64url"]);
    let refused = f
        .call(&operator(), "consent.answer", invalid_envelope)
        .await
        .unwrap_err();
    assert_eq!(refused["code"], "elicitation_invalid_answer");
    let pending = f
        .ok(
            &source,
            "consent.get",
            json!({"elicitation_id":replacement}),
        )
        .await;
    assert_eq!(pending["state"], "pending");

    f.clock.set(NOW + WINDOW);
    let late = capture(
        &f,
        &local_desktop(),
        "consent.answer",
        allow("local-desktop", &replacement, &fleet),
    )
    .await;
    assert_ne!(late["reply"]["result"]["ok"], true, "{late}");
    let read = f
        .ok(
            &source,
            "consent.get",
            json!({"elicitation_id":replacement}),
        )
        .await;
    assert_eq!(read["state"], "expired");
    assert!(read["secret_use_answer"].is_null());
}

pub async fn advertised_features() {
    let manifest = serde_json::to_value(ck_cingulate::manifest()).unwrap();
    assert!(manifest["capabilities"]["provides"]
        .as_array()
        .unwrap()
        .contains(&json!("secret-program-input/v1")));
    let decoded = cingulate_decode::ConsentRequest::decode(vault_filing(&statement())).unwrap();
    assert_eq!(
        decoded.features_to_allow().unwrap().unwrap(),
        ["secret-use-approval", "secret-use-envelope", FEATURE]
    );

    let f = fixture().await;
    let app = local_desktop();
    for new in [false, true] {
        f.ok(
            &app,
            "consent.list_pending",
            json!({"clientFeatures":features(new)}),
        )
        .await;
        let query = f
            .ok(
                &vault(),
                "consent.app_features",
                json!({"features":features(true)}),
            )
            .await;
        let lacks = if new { json!([]) } else { json!([FEATURE]) };
        assert_eq!(query["apps"][0]["lacks"], lacks, "{query}");
    }
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let mut routes = serde_json::Map::new();
    for route in ["paired-phone", "paired-desktop", "local-desktop"] {
        routes.insert(route.into(), card(route).await);
    }
    [
        ("statements.json", valid_statements().await),
        ("refusals.json", invalid_statements().await),
        ("routes.json", Value::Object(routes)),
    ]
    .into_iter()
    .map(|(name, value)| {
        let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
        bytes.push(b'\n');
        (name.to_owned(), bytes)
    })
    .collect()
}
