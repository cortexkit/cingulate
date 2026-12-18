use cingulate_grant::{render, valid_row_key, CardRow, GrantPayload, Name, Names, RecordFacts};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{encode, secret_inputs, ISSUED};

pub(super) const CORPUS: &str = "grant-secrets-v1";

fn names(ids: &[String], same_name: bool) -> Names {
    let mut names = Names::default();
    for (i, id) in ids.iter().enumerate() {
        names.computers.insert(
            id.clone(),
            Name {
                name: if same_name || i == 0 {
                    "Dev box".into()
                } else {
                    "Build box".into()
                },
                source: "paired".into(),
            },
        );
    }
    names.agents.insert(
        "agent-A".into(),
        Name {
            name: "Builder".into(),
            source: "module".into(),
        },
    );
    names
}

fn record(value: &Value, bytes: &[u8]) -> Value {
    json!({
        "id": value["grant_id"], "issuer": value["issuer"], "computers": value["computers"],
        "payload_digest": format!("{:x}", Sha256::digest(bytes)), "issued_at_ms": ISSUED,
    })
}

fn check_render(case: &str, rows: &[CardRow]) {
    for row in rows {
        assert!(valid_row_key(&row.row_key), "{case}: {}", row.row_key);
        if let Some(flow) = &row.holder.flow {
            assert_eq!(row.holder.name, flow.flow_id);
            assert_eq!(row.holder.name_source, "payload");
            assert_eq!(flow.code_hash_short.len(), 12);
            assert!(row.holder.workers.is_none());
        }
    }
    match case {
        "flow-api-key-and-site-login" => {
            assert_eq!(rows[0].methods.as_deref().unwrap(), ["GET", "POST"]);
            assert!(rows[1].methods.is_none());
        }
        "flow-key-escaping" => assert_eq!(rows[0].row_key, format!(
            "flow:{}:fetch%3A%25%7C%2A:install%3A%253A:7:{}|credential:credential:tokenkey:appstoreconnect|*",
            "10000000000000000000000000000000", "ab".repeat(32)
        )),
        "same-flow-two-computers" => {
            assert_ne!(rows[0].row_key, rows[1].row_key);
            assert_ne!(rows[0].holder.flow.as_ref().unwrap().machine_id, rows[1].holder.flow.as_ref().unwrap().machine_id);
        }
        "changed-code-hash" => {
            assert_ne!(rows[0].row_key, rows[1].row_key);
            assert_ne!(rows[0].holder.flow.as_ref().unwrap().code_hash_short, rows[1].holder.flow.as_ref().unwrap().code_hash_short);
        }
        "flow-api-key" => assert_eq!(rows[0].subject.destination_line.as_deref(), Some("Sent only to api.github.com/repos")),
        "flow-saved-token-key" | "flow-with-groups" => {
            assert_eq!(rows[0].subject.destination_line.as_deref(), Some("Sent only to api.appstoreconnect.apple.com/v1"));
            assert!(rows[0].subject.destination_computer.is_none());
            assert_eq!(rows[0].methods.as_deref().unwrap(), ["GET"]);
        }
        "agent-secret" | "agent-secret-head-only" | "agent-secret-with-workers" => {
            assert_eq!(rows[0].holder.workers, Some(case == "agent-secret-with-workers"));
            assert_eq!(rows[0].subject.destination_line.as_deref(), Some("Sent only to api.github.com/repos"));
        }
        "flow-site-login" => assert_eq!(rows[0].subject.destination_line.as_deref(), Some("Sent only to https://accounts.example.com")),
        "multiple-host-rules" => assert_eq!(rows[0].subject.destination_line.as_deref(), Some("Sent only to *.example.com/v1, api.example.net")),
        "multiple-origins" => assert_eq!(rows[0].subject.destination_line.as_deref(), Some("Sent only to https://accounts.example.com, https://login.example.net:443")),
        _ => {},
    }
}

pub(super) fn valid() -> Vec<Value> {
    secret_inputs::valid().into_iter().map(|(case, input)| {
        let payload = encode(input);
        let bytes = payload.canonical_bytes();
        let value = serde_json::from_slice(bytes).unwrap();
        let mut name_ids = payload.computers().to_vec();
        if case == "local-program-destination-only" {
            let id = payload.rows()[0].subject().destination.as_ref().unwrap().machine_id.as_ref().unwrap();
            assert!(!name_ids.contains(id));
            name_ids.push(id.clone());
        }
        let mut modes = vec![("known", names(&name_ids, false)), ("empty", Names::default())];
        if case == "same-flow-two-computers" {
            modes.push(("same_computer_name", names(payload.computers(), true)));
        }
        let renders: Vec<_> = modes.into_iter().map(|(mode, names)| {
            let card = render(&payload, &names);
            check_render(case, &card.rows);
            if case == "same-flow-two-computers" && mode == "same_computer_name" {
                assert!(card.computers.iter().all(|computer| computer.clash));
                assert_ne!(card.computers[0].short_id, card.computers[1].short_id);
            }
            if matches!(case, "local-program" | "local-program-destination-only") {
                let (name, source) = match (case, mode) {
                    ("local-program", "known") => ("Dev box", "paired"),
                    ("local-program-destination-only", "known") => ("Build box", "paired"),
                    ("local-program-destination-only", _) => ("Unknown computer ‹20000000›", "unknown"),
                    _ => ("Unknown computer ‹10000000›", "unknown"),
                };
                let subject = &card.rows[0].subject;
                let computer = subject.destination_computer.as_ref().unwrap();
                assert_eq!((computer.name.as_str(), computer.name_source.as_str()), (name, source));
                assert_eq!(subject.destination_line, Some(format!("Used by sudo on {name}")));
            }
            json!({"mode":mode,"names":names,"card_jcs":serde_jcs::to_string(&card).unwrap()})
        }).collect();
        json!({"case":case,"payload_utf8":std::str::from_utf8(bytes).unwrap(),"record":record(&value,bytes),"renders":renders})
    }).collect()
}

fn refusal(case: &str, body: Value, field: &str, old: bool) -> Value {
    let bytes = serde_jcs::to_vec(&body).unwrap();
    let facts = record(&body, &bytes);
    let computers: Vec<String> = serde_json::from_value(facts["computers"].clone()).unwrap();
    let id = facts["id"].as_str().unwrap();
    let payload_digest = facts["payload_digest"].as_str().unwrap();
    let error = if old {
        let error = cingulate_grant_old::GrantPayload::decode(
            &bytes,
            cingulate_grant_old::RecordFacts {
                id,
                computers: &computers,
                payload_digest,
                issued_at_ms: ISSUED,
            },
        )
        .unwrap_err();
        (error.code, error.field)
    } else {
        let error = GrantPayload::decode(
            &bytes,
            RecordFacts {
                id,
                computers: &computers,
                payload_digest,
                issued_at_ms: ISSUED,
            },
        )
        .unwrap_err();
        (error.code, error.field)
    };
    assert_eq!(
        (error.0, error.1.as_str()),
        ("invalid_field", field),
        "{case}"
    );
    json!({
        "case":case,"decoder": if old { "0.2.0" } else { "0.4.0" },
        "payload_utf8":String::from_utf8(bytes).unwrap(),"record":facts,"refusal":{"code":error.0,"field":error.1},
    })
}

pub(super) fn refusals() -> Vec<Value> {
    let flow_api = super::wire(secret_inputs::flow_api());
    let flow_site = super::wire(secret_inputs::flow_site());
    let agent = super::wire(secret_inputs::agent_secret());
    let mut with_workers = agent.clone();
    with_workers["rows"][0]["holder"]["workers"] = json!(true);
    let bot = super::wire(super::inputs::use_groups());
    let local = super::wire(secret_inputs::local_program());
    let token = super::wire(secret_inputs::input(30, vec![secret_inputs::token_row()]));
    let mut cases = Vec::new();
    let mut change = |case: &str, base: &Value, pointer: &str, value, field: &str| {
        let mut body = base.clone();
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        let object = body.pointer_mut(parent).unwrap().as_object_mut().unwrap();
        if let Some(value) = value {
            object.insert(key.into(), value);
        } else {
            object.remove(key).expect("member to remove");
        }
        cases.push(refusal(case, body, field, false));
    };
    change(
        "missing-agent-secret-workers",
        &agent,
        "/rows/0/holder/workers",
        None,
        "rows[0].holder.workers",
    );
    change(
        "non-boolean-agent-secret-workers",
        &agent,
        "/rows/0/holder/workers",
        Some(json!("false")),
        "rows[0].holder.workers",
    );
    change(
        "workers-on-non-secret-agent-row",
        &bot,
        "/rows/0/holder/workers",
        Some(json!(true)),
        "rows[0].holder.workers",
    );
    change(
        "workers-on-package-holder",
        &agent,
        "/rows/0/holder",
        Some(json!({"kind":"package","name":"my-package","workers":false})),
        "rows[0].holder.workers",
    );
    change(
        "workers-on-flow-holder",
        &flow_api,
        "/rows/0/holder/workers",
        Some(json!(true)),
        "rows[0].holder.workers",
    );
    change(
        "agent-secret-with-workers-and-expiry",
        &with_workers,
        "/expires_at_ms",
        Some(json!(secret_inputs::HEAD_ONLY_EXPIRY)),
        "rows[0].holder.workers",
    );
    change(
        "secret-with-resource",
        &agent,
        "/rows/0/resource",
        Some(json!({"kind":"host","key":"api.github.com","label":"GitHub"})),
        "rows[0].resource",
    );
    change(
        "secret-with-non-use-action",
        &agent,
        "/rows/0/actions/0/id",
        Some(json!("read")),
        "rows[0].actions",
    );
    change(
        "secret-with-other-use-label",
        &agent,
        "/rows/0/actions/0/label",
        Some(json!("Read only")),
        "rows[0].actions",
    );
    change(
        "secret-with-other-use-effect",
        &agent,
        "/rows/0/actions/0/effect",
        Some(json!("read")),
        "rows[0].actions",
    );
    change(
        "secret-with-other-use-digest",
        &agent,
        "/rows/0/actions/0/definition_digest",
        Some(json!("00".repeat(32))),
        "rows[0].actions",
    );
    change(
        "secret-without-actions",
        &agent,
        "/rows/0/actions",
        None,
        "rows[0].actions",
    );
    change(
        "secret-without-destination",
        &agent,
        "/rows/0/subject/destination",
        None,
        "rows[0].subject.destination",
    );
    change(
        "unknown-destination-kind",
        &agent,
        "/rows/0/subject/destination/kind",
        Some(json!("smtp")),
        "rows[0].subject.destination.kind",
    );
    change(
        "unknown-destination-member",
        &agent,
        "/rows/0/subject/destination/target",
        Some(json!("other")),
        "rows[0].subject.destination.target",
    );
    change(
        "destination-on-non-secret",
        &token,
        "/rows/0/subject",
        Some(json!({
            "kind":"connection","id":"connection:github",
            "destination":agent["rows"][0]["subject"]["destination"].clone(),
        })),
        "rows[0].subject.destination",
    );
    let mut computer_credential = token.clone();
    computer_credential["rows"][0]["holder"] = json!({"kind":"computer"});
    computer_credential["rows"][0]
        .as_object_mut()
        .unwrap()
        .remove("methods");
    change(
        "destination-on-non-flow-credential",
        &computer_credential,
        "/rows/0/subject/destination",
        Some(token["rows"][0]["subject"]["destination"].clone()),
        "rows[0].subject.destination",
    );
    change(
        "credential-without-destination",
        &token,
        "/rows/0/subject/destination",
        None,
        "rows[0].subject.destination",
    );
    change(
        "credential-site-login-destination",
        &token,
        "/rows/0/subject/destination",
        Some(flow_site["rows"][0]["subject"]["destination"].clone()),
        "rows[0].subject.destination.kind",
    );
    change(
        "credential-destination-machine-id",
        &token,
        "/rows/0/subject/destination/machine_id",
        Some(json!("10000000000000000000000000000000")),
        "rows[0].subject.destination.machine_id",
    );
    change(
        "credential-invalid-rule",
        &token,
        "/rows/0/subject/destination/use",
        Some(json!({
            "rules":[{"host":"*.appstoreconnect.apple.com","path_prefix":"v1"}],
            "location":"authorization_bearer",
        })),
        "rows[0].subject.destination.use.rules[0].path_prefix",
    );
    change(
        "missing-methods",
        &flow_api,
        "/rows/0/methods",
        None,
        "rows[0].methods",
    );
    change(
        "missing-methods-on-credential",
        &token,
        "/rows/0/methods",
        None,
        "rows[0].methods",
    );
    change(
        "methods-on-site-login",
        &flow_site,
        "/rows/0/methods",
        Some(json!(["GET"])),
        "rows[0].methods",
    );
    change(
        "methods-on-non-flow",
        &agent,
        "/rows/0/methods",
        Some(json!(["GET"])),
        "rows[0].methods",
    );
    change(
        "methods-inside-use",
        &flow_api,
        "/rows/0/subject/destination/use/methods",
        Some(json!(["GET"])),
        "rows[0].subject.destination.use.methods",
    );
    change(
        "unsorted-methods",
        &flow_api,
        "/rows/0/methods",
        Some(json!(["POST", "GET"])),
        "rows[0].methods[1]",
    );
    change(
        "repeated-methods",
        &flow_api,
        "/rows/0/methods",
        Some(json!(["GET", "GET"])),
        "rows[0].methods[1]",
    );
    change(
        "lowercase-method",
        &flow_api,
        "/rows/0/methods",
        Some(json!(["get"])),
        "rows[0].methods[0]",
    );
    change(
        "six-methods",
        &flow_api,
        "/rows/0/methods",
        Some(json!(["DELETE", "GET", "HEAD", "OPTIONS", "POST", "PUT"])),
        "rows[0].methods",
    );
    change(
        "flow-credential-category",
        &token,
        "/rows/0/subject/id",
        Some(json!("category:api-keys")),
        "rows[0].subject.id",
    );
    change(
        "local-program-without-machine",
        &local,
        "/rows/0/subject/destination/machine_id",
        None,
        "rows[0].subject.destination.machine_id",
    );
    let excessive = (0..17).map(|i| json!({"user":format!("user{i:02}")}));
    let targets = [
        ("empty-targets", json!([]), ""),
        ("17-targets", Value::Array(excessive.collect()), ""),
        (
            "duplicate-target",
            json!([{"user":"root"},{"user":"root"}]),
            "[1]",
        ),
        (
            "unsorted-targets",
            json!([{"user":"root"},{"user":"Admin"}]),
            "[1]",
        ),
        ("empty-user", json!([{"user":""}]), "[0].user"),
        ("65-byte-user", json!([{"user":"a".repeat(65)}]), "[0].user"),
        ("leading-hyphen-user", json!([{"user":"-root"}]), "[0].user"),
        ("non-ascii-user", json!([{"user":"røot"}]), "[0].user"),
        (
            "extra-target-member",
            json!([{"user":"root","extra":true}]),
            "[0].extra",
        ),
    ];
    for (case, targets, suffix) in targets {
        change(
            &format!("local-program-{case}"),
            &local,
            "/rows/0/subject/destination/use/targets",
            Some(targets),
            &format!("rows[0].subject.destination.use.targets{suffix}"),
        );
    }
    change(
        "bad-host",
        &agent,
        "/rows/0/subject/destination/use/host",
        Some(json!("API.GITHUB.COM")),
        "rows[0].subject.destination.use.host",
    );
    change(
        "bad-path-prefix",
        &agent,
        "/rows/0/subject/destination/use/path_prefix",
        Some(json!("/repos/")),
        "rows[0].subject.destination.use.path_prefix",
    );
    change(
        "bad-location",
        &agent,
        "/rows/0/subject/destination/use/location",
        Some(json!("json_pointer:/~2")),
        "rows[0].subject.destination.use.location",
    );
    change(
        "bad-origin",
        &flow_site,
        "/rows/0/subject/destination/use/origin",
        Some(json!("https://accounts.example.com/path")),
        "rows[0].subject.destination.use.origin",
    );
    change(
        "bad-flow-id",
        &flow_site,
        "/rows/0/holder/flow_id",
        Some(json!("mañana")),
        "rows[0].holder.flow_id",
    );
    change(
        "bad-flow-install-id",
        &flow_site,
        "/rows/0/holder/install_id",
        Some(json!("")),
        "rows[0].holder.install_id",
    );
    change(
        "bad-flow-version",
        &flow_site,
        "/rows/0/holder/version",
        Some(json!(1_i64 << 53)),
        "rows[0].holder.version",
    );
    change(
        "bad-code-hash",
        &flow_site,
        "/rows/0/holder/code_hash",
        Some(json!("AA".repeat(32))),
        "rows[0].holder.code_hash",
    );
    change(
        "bad-secret-name",
        &agent,
        "/rows/0/subject/id",
        Some(json!("_token")),
        "rows[0].subject.id",
    );

    let mut overlap = with_workers;
    overlap["rows"]
        .as_array_mut()
        .unwrap()
        .push(agent["rows"][0].clone());
    cases.push(refusal(
        "overlapping-agent-secret-coverage",
        overlap,
        "rows[1].holder.workers",
        false,
    ));
    cases.push(refusal(
        "old-flow-api-key",
        flow_api,
        "rows[0].methods",
        true,
    ));
    cases.push(refusal(
        "old-flow-site-login",
        flow_site,
        "rows[0].holder.kind",
        true,
    ));
    cases.push(refusal(
        "old-agent-secret",
        agent.clone(),
        "rows[0].holder.workers",
        true,
    ));
    let mut flow_probe = token;
    flow_probe["rows"][0]
        .as_object_mut()
        .unwrap()
        .remove("methods");
    cases.push(refusal(
        "old-flow-kind-probe",
        flow_probe,
        "rows[0].holder.kind",
        true,
    ));
    let mut secret_probe = agent;
    secret_probe["rows"][0]["holder"] = json!({"kind":"package","name":"my-package"});
    secret_probe["rows"][0]["subject"]
        .as_object_mut()
        .unwrap()
        .remove("destination");
    cases.push(refusal(
        "old-secret-kind-probe",
        secret_probe,
        "rows[0].subject.kind",
        true,
    ));
    cases
}
