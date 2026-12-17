use std::{fs, path::PathBuf};

use cingulate_grant::{
    render, Action, Decision, Effect, GrantInput, GrantPayload, Holder, Name, Names, PayloadKind,
    RecordFacts, Resource, ResourceKind, RowInput, Subject, SubjectKind,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const CORPUS: &str = "grant-payload-v1";
const ISSUED: i64 = 10_000;
const A: &str = "deadbeef100000000000000000000000";
const B: &str = "deadbeef200000000000000000000000";

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(args.is_empty() || args == ["--check"]);
    let check = args == ["--check"];
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors")
        .join(CORPUS);
    let files = [
        ("README.md", fs::read(root.join("README.md")).unwrap()),
        (
            "refusals.json",
            formatted(json!({"kind": CORPUS, "cases": refusals()})),
        ),
        (
            "valid.json",
            formatted(json!({"kind": CORPUS, "cases": valid()})),
        ),
    ];
    let sums = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect::<String>()
        .into_bytes();
    let files = files.into_iter().chain([("SHA256SUMS", sums)]);
    for (name, bytes) in files {
        let path = root.join(name);
        if check {
            assert_eq!(fs::read(path).unwrap(), bytes, "{name}");
        } else if name != "README.md" {
            fs::write(path, bytes).unwrap();
        }
    }
    println!(
        "{} 4 {CORPUS} vector files",
        if check { "Checked" } else { "Generated" }
    );
}

fn formatted(value: Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
    bytes.push(b'\n');
    bytes
}

fn action(id: &str, label: &str, effect: Effect) -> Action {
    Action {
        id: id.into(),
        definition_digest: "d7".repeat(32),
        label: label.into(),
        effect,
    }
}

fn resource(kind: ResourceKind, key: &str, label: &str) -> Resource {
    Resource {
        kind,
        key: key.into(),
        label: label.into(),
    }
}

fn row(
    holder: Holder,
    kind: SubjectKind,
    id: &str,
    resource: Option<Resource>,
    actions: Vec<Action>,
) -> RowInput {
    RowInput {
        holder,
        subject: Subject {
            kind,
            destination: None,
            id: id.into(),
        },
        resource,
        actions,
        groups: vec![],
        methods: None,
    }
}

fn bot(agent_id: &str) -> RowInput {
    row(
        Holder::Agent {
            agent_id: agent_id.into(),
            workers: None,
        },
        SubjectKind::Bot,
        "github_app:20418",
        Some(resource(
            ResourceKind::Repository,
            "github:example-org/demo",
            "example-org/demo",
        )),
        vec![
            action("github.issues.read", "Read issues", Effect::Read),
            action(
                "github.issues.comment",
                "Post comments on issues and pull requests",
                Effect::Send,
            ),
            action("github.issues.close", "Close issues", Effect::Change),
        ],
    )
}

fn input(decision: Decision, rows: Vec<RowInput>) -> GrantInput {
    GrantInput {
        grant_id: "01".repeat(16),
        issuer: "example-guard".into(),
        decision,
        rows,
        computers: vec![B.into(), A.into()],
        expires_at_ms: None,
        replaces: Vec::new(),
    }
}

fn valid() -> Vec<Value> {
    let read = || vec![action("example.read", "Read items", Effect::Read)];
    let keep = input(
        Decision::KeepExisting,
        vec![bot("agent_example_b"), bot("agent_example_a")],
    );
    let mut resources = input(
        Decision::InstallAndUse,
        vec![
            row(
                Holder::Project {
                    project_root: "/work/demo".into(),
                },
                SubjectKind::Connection,
                "mail-1",
                Some(resource(
                    ResourceKind::MailDomain,
                    "example.test",
                    "example.test",
                )),
                read(),
            ),
            row(
                Holder::Package {
                    name: "example.tools".into(),
                },
                SubjectKind::Package,
                "tools-1",
                Some(resource(
                    ResourceKind::Folder,
                    "shared-reports",
                    "Shared reports",
                )),
                read(),
            ),
            row(
                Holder::Computer,
                SubjectKind::Ability,
                "browser-1",
                Some(resource(
                    ResourceKind::Host,
                    "docs.example.test",
                    "docs.example.test",
                )),
                read(),
            ),
            row(
                Holder::Computer,
                SubjectKind::Credential,
                "credential:42",
                Some(resource(ResourceKind::Account, "acct-42", "Demo account")),
                read(),
            ),
            row(
                Holder::Computer,
                SubjectKind::Credential,
                "category:build",
                Some(resource(
                    ResourceKind::Target,
                    "sandbox-build",
                    "Sandbox build",
                )),
                read(),
            ),
        ],
    );
    resources.expires_at_ms = Some(25_000);
    resources.replaces = vec!["03".repeat(16), "02".repeat(16)];

    let sixty_four = input(
        Decision::Install,
        (0..64)
            .rev()
            .map(|index| {
                row(
                    Holder::Computer,
                    SubjectKind::Package,
                    &format!("package-{index:02}"),
                    None,
                    read(),
                )
            })
            .collect(),
    );

    let mut literal_keys = input(
        Decision::Use,
        vec![
            row(
                Holder::Computer,
                SubjectKind::Ability,
                "x|y",
                Some(resource(ResourceKind::Target, "z", "Z")),
                read(),
            ),
            row(
                Holder::Computer,
                SubjectKind::Ability,
                "x",
                Some(resource(ResourceKind::Target, "y|z", "Y and Z")),
                read(),
            ),
            row(
                Holder::Computer,
                SubjectKind::Ability,
                "x",
                Some(resource(ResourceKind::Target, "*", "Literal asterisk")),
                read(),
            ),
            row(
                Holder::Computer,
                SubjectKind::Ability,
                "x",
                Some(resource(
                    ResourceKind::Target,
                    "%2A",
                    "Literal percent sequence",
                )),
                read(),
            ),
            row(
                Holder::Computer,
                SubjectKind::Ability,
                "x",
                Some(resource(ResourceKind::Account, "y|z", "Demo account")),
                read(),
            ),
            row(Holder::Computer, SubjectKind::Ability, "x", None, read()),
            row(
                Holder::Computer,
                SubjectKind::Ability,
                "unicode-actions",
                None,
                vec![
                    action("é", "Composed action", Effect::Read),
                    action("e\u{301}", "Decomposed action", Effect::Read),
                ],
            ),
        ],
    );
    literal_keys.expires_at_ms = Some((1_i64 << 53) - 1);
    [
        (
            "vault-bot",
            input(Decision::Use, vec![bot("agent_example_a")]),
        ),
        ("holder-subject-resource-kinds", resources),
        ("64-rows", sixty_four),
        (
            "multi-agent-approval",
            input(
                Decision::Use,
                vec![bot("agent_example_b"), bot("agent_example_a")],
            ),
        ),
        ("keep-existing", keep),
        ("row-key-escaping-and-byte-order", literal_keys),
    ]
    .into_iter()
    .map(|(case, input)| valid_case(case, input))
    .collect()
}

fn names_for(payload: &GrantPayload) -> Names {
    fn named(name: impl Into<String>, source: &str) -> Name {
        Name {
            name: name.into(),
            source: source.into(),
        }
    }
    let mut names = Names::default();
    names
        .computers
        .insert(A.into(), named("Studio computer", "paired"));
    names
        .computers
        .insert(B.into(), named("Studio computer", "fleet"));
    for (index, row) in payload.rows().iter().enumerate() {
        match row.holder() {
            Holder::Agent { agent_id, workers } => {
                assert!(workers.is_none(), "worker coverage uses grant-payload/v2");
                names.agents.insert(
                    agent_id.clone(),
                    named(format!("Agent {}", index + 1), "directory"),
                );
            }
            Holder::Project { project_root } => {
                names
                    .projects
                    .insert(project_root.clone(), named("Demo project", "directory"));
            }
            Holder::Package { name } => {
                names
                    .packages
                    .insert(name.clone(), named("Demo tools", "catalog"));
            }
            Holder::Computer => {}
            Holder::Flow { .. } => unreachable!("flow holders use grant-payload/v2"),
        }
        names
            .subjects
            .entry(row.subject().id.clone())
            .or_insert_with(|| {
                named(
                    if row.subject().kind == SubjectKind::Bot {
                        "Demo GitHub App".into()
                    } else {
                        format!("Catalog item {}", index + 1)
                    },
                    "catalog",
                )
            });
    }
    names
}

fn valid_case(case: &str, input: GrantInput) -> Value {
    let payload = GrantPayload::encode(input, ISSUED).unwrap();
    let id = payload.grant_id();
    let computers = payload.computers();
    let digest = payload.payload_digest();
    let record = RecordFacts {
        id,
        computers,
        payload_digest: &digest,
        issued_at_ms: ISSUED,
    };
    let decoded = GrantPayload::decode(payload.canonical_bytes(), record).unwrap();
    assert_eq!(decoded, payload);

    let full = names_for(&payload);
    let mut partial = full.clone();
    partial.computers.remove(B);
    if let Some(name) = partial.computers.get_mut(A) {
        name.name = "Unknown computer ‹deadbeef2›".into();
    }
    partial.agents.pop_first();
    partial.projects.clear();
    partial.packages.clear();
    partial.subjects.pop_first();
    let renders: Vec<_> = [
        ("full", full),
        ("partial", partial),
        ("empty", Names::default()),
    ]
    .into_iter()
    .map(|(mode, names)| {
        json!({
            "mode": mode, "names": names,
            "card_jcs": serde_jcs::to_string(&render(&decoded, &names)).unwrap(),
        })
    })
    .collect();
    json!({
        "case": case,
        "payload_utf8": std::str::from_utf8(payload.canonical_bytes()).unwrap(),
        "record": {"id": id, "computers": computers, "payload_digest": digest, "issued_at_ms": ISSUED},
        "renders": renders,
    })
}

fn refusals() -> Vec<Value> {
    let payload =
        GrantPayload::encode(input(Decision::Use, vec![bot("agent_example_a")]), ISSUED).unwrap();
    let base: Value = serde_json::from_slice(payload.canonical_bytes()).unwrap();
    let record = json!({
        "id": payload.grant_id(), "computers": payload.computers(),
        "payload_digest": payload.payload_digest(), "issued_at_ms": ISSUED,
    });
    let mut cases = Vec::new();

    let checked = |name, bytes: &[u8], mut record: Value, code, field| {
        record["payload_digest"] = json!(format!("{:x}", Sha256::digest(bytes)));
        refusal(name, bytes, record, code, field)
    };
    let mut edited = |name, body: Value, field| {
        let mut record = record.clone();
        // Keep typed carrying fields matched so their grammar is tested next.
        if body["grant_id"].is_string() {
            record["id"] = body["grant_id"].clone();
        }
        if body["computers"]
            .as_array()
            .is_some_and(|ids| ids.iter().all(Value::is_string))
        {
            record["computers"] = body["computers"].clone();
        }
        cases.push(checked(
            name,
            &serde_jcs::to_vec(&body).unwrap(),
            record,
            "invalid_field",
            field,
        ));
    };

    for (name, pointer, value, field) in [
        ("wrong-kind", "/kind", json!("grant-payload/v2"), "kind"),
        (
            "malformed-grant-id",
            "/grant_id",
            json!("ABCDEF"),
            "grant_id",
        ),
        (
            "malformed-issuer",
            "/issuer",
            json!("Example_Guard"),
            "issuer",
        ),
        ("wrong-decision", "/decision", json!("approve"), "decision"),
        ("no-rows", "/rows", json!([]), "rows"),
        (
            "too-many-rows",
            "/rows",
            json!(vec![base["rows"][0].clone(); 65]),
            "rows",
        ),
        (
            "duplicate-row-key",
            "/rows",
            json!(vec![base["rows"][0].clone(); 2]),
            "rows[1]",
        ),
        (
            "unknown-holder",
            "/rows/0/holder/kind",
            json!("fleet"),
            "rows[0].holder.kind",
        ),
        (
            "agent-id-too-long",
            "/rows/0/holder/agent_id",
            json!("é".repeat(129)),
            "rows[0].holder.agent_id",
        ),
        (
            "relative-project",
            "/rows/0/holder",
            json!({"kind":"project", "project_root":"work/demo"}),
            "rows[0].holder.project_root",
        ),
        (
            "nul-project",
            "/rows/0/holder",
            json!({"kind":"project", "project_root":"/work/\0demo"}),
            "rows[0].holder.project_root",
        ),
        (
            "empty-package-name",
            "/rows/0/holder",
            json!({"kind":"package", "name":""}),
            "rows[0].holder.name",
        ),
        (
            "unknown-subject",
            "/rows/0/subject/kind",
            json!("service"),
            "rows[0].subject.kind",
        ),
        (
            "bot-slug",
            "/rows/0/subject/id",
            json!("github_app:demo-bot"),
            "rows[0].subject.id",
        ),
        (
            "bot-leading-zero",
            "/rows/0/subject/id",
            json!("github_app:020418"),
            "rows[0].subject.id",
        ),
        (
            "bot-app-id-too-long",
            "/rows/0/subject/id",
            json!("github_app:123456789012345678901"),
            "rows[0].subject.id",
        ),
        (
            "credential-no-prefix",
            "/rows/0/subject",
            json!({"kind":"credential", "id":"42"}),
            "rows[0].subject.id",
        ),
        (
            "subject-control",
            "/rows/0/subject",
            json!({"kind":"ability", "id":"\u{85}"}),
            "rows[0].subject.id",
        ),
        (
            "null-resource",
            "/rows/0/resource",
            Value::Null,
            "rows[0].resource",
        ),
        (
            "unknown-resource",
            "/rows/0/resource/kind",
            json!("private"),
            "rows[0].resource.kind",
        ),
        (
            "uppercase-repository",
            "/rows/0/resource/key",
            json!("github:Example-org/demo"),
            "rows[0].resource.key",
        ),
        (
            "numeric-repository",
            "/rows/0/resource/key",
            json!("github:123456"),
            "rows[0].resource.key",
        ),
        (
            "resource-label-too-long",
            "/rows/0/resource/label",
            json!("🌱".repeat(121)),
            "rows[0].resource.label",
        ),
        (
            "empty-resource-label",
            "/rows/0/resource/label",
            json!(""),
            "rows[0].resource.label",
        ),
        (
            "resource-label-line-break",
            "/rows/0/resource/label",
            json!("example\u{2028}demo"),
            "rows[0].resource.label",
        ),
        (
            "no-actions",
            "/rows/0/actions",
            json!([]),
            "rows[0].actions",
        ),
        (
            "too-many-actions",
            "/rows/0/actions",
            json!(vec![base["rows"][0]["actions"][0].clone(); 33]),
            "rows[0].actions",
        ),
        (
            "action-id-too-long",
            "/rows/0/actions/0/id",
            json!("é".repeat(65)),
            "rows[0].actions[0].id",
        ),
        (
            "bad-definition-digest",
            "/rows/0/actions/0/definition_digest",
            json!("A0".repeat(32)),
            "rows[0].actions[0].definition_digest",
        ),
        (
            "action-label-bidi",
            "/rows/0/actions/0/label",
            json!("Close\u{202e} issues"),
            "rows[0].actions[0].label",
        ),
        (
            "action-label-control",
            "/rows/0/actions/0/label",
            json!("Close\tissues"),
            "rows[0].actions[0].label",
        ),
        (
            "unknown-effect",
            "/rows/0/actions/0/effect",
            json!("deny"),
            "rows[0].actions[0].effect",
        ),
        ("no-computers", "/computers", json!([]), "computers"),
        (
            "too-many-computers",
            "/computers",
            json!(vec![A; 65]),
            "computers",
        ),
        (
            "fleet-computer",
            "/computers",
            json!(["fleet"]),
            "computers[0]",
        ),
        (
            "wrong-computer-type",
            "/computers",
            json!([1]),
            "computers[0]",
        ),
        (
            "uppercase-computer",
            "/computers",
            json!([A.to_uppercase()]),
            "computers[0]",
        ),
        (
            "unsorted-computers",
            "/computers",
            json!([B, A]),
            "computers[1]",
        ),
        (
            "duplicate-computers",
            "/computers",
            json!([A, A]),
            "computers[1]",
        ),
        (
            "float-expiry",
            "/expires_at_ms",
            json!(ISSUED as f64 + 0.5),
            "expires_at_ms",
        ),
        (
            "expiry-at-issuance",
            "/expires_at_ms",
            json!(ISSUED),
            "expires_at_ms",
        ),
        (
            "too-large-expiry",
            "/expires_at_ms",
            json!(1_i64 << 53),
            "expires_at_ms",
        ),
        (
            "too-many-replaces",
            "/replaces",
            json!(vec!["02".repeat(16); 17]),
            "replaces",
        ),
        (
            "bad-replaces-id",
            "/replaces",
            json!(["old-grant"]),
            "replaces[0]",
        ),
        (
            "unsorted-replaces",
            "/replaces",
            json!(["03".repeat(16), "02".repeat(16)]),
            "replaces[1]",
        ),
        (
            "duplicate-replaces",
            "/replaces",
            json!(["02".repeat(16), "02".repeat(16)]),
            "replaces[1]",
        ),
    ] {
        let mut body = base.clone();
        *body.pointer_mut(pointer).unwrap() = value;
        edited(name, body, field);
    }

    for (name, pointer, field) in [
        ("unknown-top-level-member", "", "unexpected"),
        ("unknown-row-member", "/rows/0", "rows[0].unexpected"),
        (
            "unknown-holder-member",
            "/rows/0/holder",
            "rows[0].holder.unexpected",
        ),
        (
            "unknown-subject-member",
            "/rows/0/subject",
            "rows[0].subject.unexpected",
        ),
        (
            "unknown-resource-member",
            "/rows/0/resource",
            "rows[0].resource.unexpected",
        ),
        (
            "unknown-action-member",
            "/rows/0/actions/0",
            "rows[0].actions[0].unexpected",
        ),
    ] {
        let mut body = base.clone();
        body.pointer_mut(pointer).unwrap()["unexpected"] = json!(true);
        edited(name, body, field);
    }

    let mut missing = base.clone();
    missing.as_object_mut().unwrap().remove("expires_at_ms");
    edited("missing-expiry", missing, "expires_at_ms");

    let mut changed = base.clone();
    changed["rows"][0]["actions"]
        .as_array_mut()
        .unwrap()
        .swap(0, 1);
    edited("unsorted-actions", changed, "rows[0].actions[1].id");
    let mut changed = base.clone();
    changed["rows"][0]["actions"][1]["id"] = changed["rows"][0]["actions"][0]["id"].clone();
    edited("duplicate-action-id", changed, "rows[0].actions[1].id");
    let mut changed = base.clone();
    let mut other = changed["rows"][0].clone();
    other["holder"]["agent_id"] = json!("agent_example_z");
    changed["rows"].as_array_mut().unwrap().insert(0, other);
    edited("unsorted-rows", changed, "rows[1]");

    let mut changed = base.clone();
    changed["expires_at_ms"] = json!(-1);
    let mut earlier = record.clone();
    earlier["issued_at_ms"] = json!(-2);
    cases.push(checked(
        "negative-expiry",
        &serde_jcs::to_vec(&changed).unwrap(),
        earlier,
        "invalid_field",
        "expires_at_ms",
    ));

    let bytes = payload.canonical_bytes();
    let mut trailing = bytes.to_vec();
    trailing.push(b'\n');
    let duplicate = format!(
        "{{\"kind\":\"grant-payload/v1\",{}",
        &std::str::from_utf8(bytes).unwrap()[1..]
    );
    let exponent = std::str::from_utf8(bytes)
        .unwrap()
        .replace("\"expires_at_ms\":null", "\"expires_at_ms\":2e4");
    for (name, bytes, code) in [
        ("malformed-json", b"{".as_slice(), "invalid_json"),
        (
            "noncanonical-whitespace",
            trailing.as_slice(),
            "payload_not_canonical",
        ),
        (
            "duplicate-json-member",
            duplicate.as_bytes(),
            "payload_not_canonical",
        ),
        (
            "exponent-expiry",
            exponent.as_bytes(),
            "payload_not_canonical",
        ),
        ("invalid-utf8", b"\"\xff\"".as_slice(), "invalid_json"),
        ("over-size-limit", &vec![b' '; 65_537], "payload_too_large"),
    ] {
        let mut case = checked(name, bytes, record.clone(), code, "$");
        if name == "over-size-limit" {
            case.as_object_mut().unwrap().remove("payload_utf8");
            case["payload_repeat"] = json!({"utf8": " ", "count": bytes.len()});
        }
        cases.push(case);
    }

    for (name, field, value, code) in [
        (
            "digest-mismatch",
            "payload_digest",
            json!(payload.payload_digest().to_uppercase()),
            "payload_digest_mismatch",
        ),
        (
            "grant-id-mismatch",
            "id",
            json!("02".repeat(16)),
            "grant_id_mismatch",
        ),
        (
            "computer-list-mismatch",
            "computers",
            json!([B, A]),
            "computers_mismatch",
        ),
    ] {
        let mut mismatched = record.clone();
        mismatched[field] = value;
        let path = if field == "id" { "grant_id" } else { field };
        cases.push(refusal(name, bytes, mismatched, code, path));
    }
    cases
}

fn refusal(name: &str, bytes: &[u8], record: Value, code: &str, field: &str) -> Value {
    let computers: Vec<String> = serde_json::from_value(record["computers"].clone()).unwrap();
    let facts = RecordFacts {
        id: record["id"].as_str().unwrap(),
        computers: &computers,
        payload_digest: record["payload_digest"].as_str().unwrap(),
        issued_at_ms: record["issued_at_ms"].as_i64().unwrap(),
    };
    let decoded = GrantPayload::decode(bytes, facts);
    if name == "wrong-kind" {
        // The pinned refusal records a v1-only reader. These bytes now decode as v2.
        assert_eq!(decoded.unwrap().kind(), PayloadKind::V2);
        assert_eq!((code, field), ("invalid_field", "kind"));
    } else {
        let actual = decoded.unwrap_err();
        assert_eq!(
            (actual.code, actual.field.as_str()),
            (code, field),
            "{name}"
        );
    }
    let mut vector =
        json!({"case": name, "record": record, "refusal": {"code": code, "field": field}});
    match std::str::from_utf8(bytes) {
        Ok(text) => vector["payload_utf8"] = json!(text),
        Err(_) => {
            vector["payload_hex"] = json!(bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>())
        }
    }
    vector
}
