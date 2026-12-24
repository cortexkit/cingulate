use std::{collections::BTreeSet, fs, path::PathBuf};

use cingulate_grant::{
    covers, permission_lines, render, render_deny, resource_label, valid_row_key, AccessRequest,
    Action, Covers, Decision, DenyComputers, DenyHolder, DenyInput, DenyPayload, DenyRecordFacts,
    DenyRowInput, DenySubject, Effect, GrantInput, GrantPayload, Holder, Name, Names, PayloadKind,
    RecordFacts, RequestedSubject, Resource, ResourceKind, RowInput, Subject, SubjectKind,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const CORPUS: &str = "grant-project-folders-v1";
const ISSUER: &str = "example-guard";
const COMPUTER: &str = "10000000000000000000000000000000";
const ISSUED: i64 = 1_800_000_000_000;
const FIELD: &str = "rows[0].holder.project_root";

use Covers::{CannotTell, No, Yes};

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(args.is_empty() || args == ["--check"]);
    let check = !args.is_empty();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors")
        .join(CORPUS);
    if !check {
        fs::create_dir_all(&root).unwrap();
    }
    let files = [
        ("README.md", fs::read(root.join("README.md")).unwrap()),
        (
            "refusals.json",
            formatted(json!({"kind": CORPUS, "cases": refusals()})),
        ),
        (
            "valid.json",
            formatted(json!({
                "kind": CORPUS,
                "cases": valid(),
                "covers": covers_cases(),
            })),
        ),
    ];
    let sums = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect::<String>()
        .into_bytes();
    if check {
        let actual: BTreeSet<String> = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        let expected: BTreeSet<String> = files
            .iter()
            .map(|(name, _)| (*name).to_owned())
            .chain([String::from("SHA256SUMS")])
            .collect();
        assert_eq!(actual, expected, "{CORPUS} directory entries");
    }
    for (name, bytes) in files.into_iter().chain([("SHA256SUMS", sums)]) {
        let path = root.join(name);
        if check {
            assert_eq!(fs::read(path).unwrap(), bytes, "{CORPUS}/{name}");
        } else if name != "README.md" && fs::read(&path).ok().as_deref() != Some(&bytes) {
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

/// The five folders of the set with their case names and expected holder keys.
fn folders() -> [(&'static str, &'static str, &'static str); 5] {
    [
        ("posix-folder", "/Users/zoe/demo", "project:/Users/zoe/demo"),
        (
            "drive-folder",
            r"C:\Users\zoe\demo",
            r"project:C:\Users\zoe\demo",
        ),
        ("whole-drive", r"C:\", r"project:C:\"),
        (
            "network-folder",
            r"\\server\share\demo",
            r"project:\\server\share\demo",
        ),
        (
            "space-and-umlaut",
            r"C:\Users\zoe\Größe demo",
            r"project:C:\Users\zoe\Größe demo",
        ),
    ]
}

fn website() -> Resource {
    Resource {
        kind: ResourceKind::Website,
        key: "domain:example.com".into(),
        label: resource_label(ResourceKind::Website, "domain:example.com").unwrap(),
    }
}

fn grant_input(index: usize, root: &str) -> GrantInput {
    GrantInput {
        grant_id: ["a1", "a2", "a3", "a4", "a5"][index].repeat(16),
        issuer: ISSUER.into(),
        decision: Decision::Use,
        rows: vec![RowInput {
            holder: Holder::Project {
                project_root: root.into(),
            },
            subject: Subject {
                kind: SubjectKind::Ability,
                id: "browser".into(),
                destination: None,
            },
            resource: Some(website()),
            actions: vec![Action {
                id: "browser.browse".into(),
                definition_digest: "de".repeat(32),
                label: "Browse".into(),
                effect: Effect::Change,
            }],
            groups: vec![],
            methods: None,
        }],
        computers: vec![COMPUTER.into()],
        expires_at_ms: None,
        replaces: vec![],
    }
}

fn deny_input(deny_id: &str, root: &str) -> DenyInput {
    DenyInput {
        deny_id: deny_id.into(),
        issuer: ISSUER.into(),
        computers: DenyComputers::Fleet,
        rows: vec![DenyRowInput {
            holder: DenyHolder::Project {
                project_root: root.into(),
            },
            subject: DenySubject {
                kind: SubjectKind::Ability,
                id: "browser".into(),
            },
            resource: Some(website()),
            actions: None,
        }],
    }
}

fn names(root: &str) -> Names {
    Names {
        computers: [(
            COMPUTER.into(),
            Name {
                name: "Study computer".into(),
                source: "paired".into(),
            },
        )]
        .into(),
        projects: [(
            root.into(),
            Name {
                name: "Demo".into(),
                source: "directory".into(),
            },
        )]
        .into(),
        ..Names::default()
    }
}

fn permission_payload(index: usize, root: &str, holder_key: &str) -> Value {
    let encoded = GrantPayload::encode(grant_input(index, root), ISSUED).unwrap();
    assert_eq!(encoded.kind(), PayloadKind::V1);
    let bytes = encoded.canonical_bytes();
    let digest = encoded.payload_digest();
    let payload = GrantPayload::decode(
        bytes,
        RecordFacts {
            id: encoded.grant_id(),
            computers: encoded.computers(),
            payload_digest: &digest,
            issued_at_ms: ISSUED,
        },
    )
    .unwrap();
    assert_eq!(payload, encoded);
    let row_key = format!("{holder_key}|ability:browser|website:domain:example.com");
    assert_eq!(payload.rows()[0].row_key(), row_key);
    assert!(valid_row_key(&row_key));

    let renders: Vec<_> = [("full", names(root)), ("empty", Names::default())]
        .into_iter()
        .map(|(mode, names)| {
            let line = permission_lines(&payload, &names);
            let card_jcs = serde_jcs::to_string(&render(&payload, &names)).unwrap();
            json!({
                "mode": mode,
                "names": names,
                "card_jcs": card_jcs,
                "line": line,
            })
        })
        .collect();
    assert_eq!(
        renders[0]["line"],
        json!(["Everybody in Demo may browse on example.com and everything below it."])
    );
    assert_eq!(
        renders[1]["line"],
        json!([format!(
            "Everybody in {root} may browse on example.com and everything below it."
        )])
    );

    json!({
        "payload_utf8": std::str::from_utf8(bytes).unwrap(),
        "payload_digest": digest,
        "record": {
            "id": payload.grant_id(),
            "computers": payload.computers(),
            "payload_digest": digest,
            "issued_at_ms": ISSUED,
        },
        "row_key": row_key,
        "renders": renders,
    })
}

fn deny_payload(deny_id: &str, root: &str, holder_key: &str) -> Value {
    let input = deny_input(deny_id, root);
    let encoded = DenyPayload::encode(input).unwrap();
    let bytes = encoded.canonical_bytes();
    let digest = encoded.payload_digest();
    let payload = DenyPayload::decode(
        bytes,
        DenyRecordFacts {
            id: encoded.deny_id(),
            issuer: encoded.issuer(),
            computers: encoded.computers(),
            payload_digest: &digest,
        },
    )
    .unwrap();
    assert_eq!(payload, encoded);
    let row_key = format!("{holder_key}|ability:browser|website:domain:example.com");
    assert_eq!(payload.rows()[0].row_key(), row_key);

    let renders: Vec<_> = [("full", names(root)), ("empty", Names::default())]
        .into_iter()
        .map(|(mode, names)| {
            let card = render_deny(&payload, &names);
            let lines: Vec<_> = card.rows.iter().map(|row| row.line.clone()).collect();
            let card_jcs = serde_jcs::to_string(&card).unwrap();
            json!({
                "mode": mode,
                "names": names,
                "card_jcs": card_jcs,
                "line": lines,
            })
        })
        .collect();
    assert_eq!(
        renders[0]["line"],
        json!(["No Fonso in Demo may open example.com and everything below it."])
    );
    assert_eq!(
        renders[1]["line"],
        json!([format!(
            "No Fonso in {root} may open example.com and everything below it."
        )])
    );

    json!({
        "payload_utf8": std::str::from_utf8(bytes).unwrap(),
        "payload_digest": digest,
        "record": {
            "id": payload.deny_id(),
            "issuer": payload.issuer(),
            "computers": payload.computers(),
            "payload_digest": digest,
        },
        "row_key": row_key,
        "renders": renders,
    })
}

fn valid() -> Vec<Value> {
    folders()
        .into_iter()
        .enumerate()
        .map(|(index, (case, root, holder_key))| {
            let deny_id = ["d1", "d2", "d3", "d4", "d5"][index].repeat(16);
            json!({
                "case": case,
                "project_root": root,
                "permission": permission_payload(index, root, holder_key),
                "refusal": deny_payload(&deny_id, root, holder_key),
            })
        })
        .collect()
}

fn refused_grant(root: &str) -> Value {
    let mut body: Value = serde_json::from_slice(
        GrantPayload::encode(grant_input(0, "/work/demo"), ISSUED)
            .unwrap()
            .canonical_bytes(),
    )
    .unwrap();
    body["rows"][0]["holder"]["project_root"] = json!(root);
    let bytes = serde_jcs::to_vec(&body).unwrap();
    let digest = format!("{:x}", Sha256::digest(&bytes));
    let error = GrantPayload::decode(
        &bytes,
        RecordFacts {
            id: body["grant_id"].as_str().unwrap(),
            computers: &[COMPUTER.into()],
            payload_digest: &digest,
            issued_at_ms: ISSUED,
        },
    )
    .expect_err(root);
    assert_eq!(
        (error.code, error.field.as_str()),
        ("invalid_field", FIELD),
        "{root:?}"
    );
    json!({
        "payload_kind": "grant-payload/v1",
        "payload_utf8": String::from_utf8(bytes).unwrap(),
        "record": {
            "id": body["grant_id"],
            "computers": [COMPUTER],
            "payload_digest": digest,
            "issued_at_ms": ISSUED,
        },
        "refusal": error,
    })
}

fn refused_deny(root: &str) -> Value {
    let mut body: Value = serde_json::from_slice(
        DenyPayload::encode(deny_input(&"d0".repeat(16), "/work/demo"))
            .unwrap()
            .canonical_bytes(),
    )
    .unwrap();
    body["rows"][0]["holder"]["project_root"] = json!(root);
    let bytes = serde_jcs::to_vec(&body).unwrap();
    let digest = format!("{:x}", Sha256::digest(&bytes));
    let computers = DenyComputers::Fleet;
    let error = DenyPayload::decode(
        &bytes,
        DenyRecordFacts {
            id: body["deny_id"].as_str().unwrap(),
            issuer: body["issuer"].as_str().unwrap(),
            computers: &computers,
            payload_digest: &digest,
        },
    )
    .expect_err(root);
    assert_eq!(
        (error.code, error.field.as_str()),
        ("invalid_field", FIELD),
        "{root:?}"
    );
    json!({
        "payload_kind": "deny-payload/v1",
        "payload_utf8": String::from_utf8(bytes).unwrap(),
        "record": {
            "id": body["deny_id"],
            "issuer": body["issuer"],
            "computers": "fleet",
            "payload_digest": digest,
        },
        "refusal": error,
    })
}

fn refusals() -> Vec<Value> {
    let forms = [
        ("forward-slashes", "C:/demo".to_owned()),
        ("small-drive-letter", r"c:\demo".to_owned()),
        ("drive-relative", "C:demo".to_owned()),
        ("drive-letter-only", "C:".to_owned()),
        ("trailing-backslash", r"C:\demo\".to_owned()),
        ("dot-dot-part", r"C:\a\..\b".to_owned()),
        ("dot-part", r"C:\a\.\b".to_owned()),
        ("device-namespace", r"\\?\C:\demo".to_owned()),
        ("device-drive", r"\\.\PhysicalDrive0".to_owned()),
        ("share-missing", r"\\server".to_owned()),
        ("share-trailing-backslash", r"\\server\share\".to_owned()),
        ("colon-in-part", r"C:\demo\a:b".to_owned()),
        ("colon-in-share", r"\\server\share\a:b".to_owned()),
        ("relative-windows-path", r"Users\zoe\demo".to_owned()),
        ("empty-folder", String::new()),
        ("nul-in-folder", "C:\\Users\\zoe\0demo".to_owned()),
        (
            "windows-folder-over-1024-bytes",
            format!(r"C:\{}", "a".repeat(1022)),
        ),
        (
            "slash-folder-over-1024-bytes",
            format!("/{}", "a".repeat(1024)),
        ),
    ];
    let mut cases = Vec::new();
    for (name, root) in forms {
        let mut grant = refused_grant(&root);
        grant["case"] = json!(format!("{name}-grant"));
        let mut deny = refused_deny(&root);
        deny["case"] = json!(format!("{name}-deny"));
        cases.push(grant);
        cases.push(deny);
    }
    let mut distinct = BTreeSet::new();
    for case in &cases {
        assert!(distinct.insert(case["case"].to_string()), "{case}");
    }
    cases
}

fn covers_cases() -> Vec<Value> {
    let mut cases = Vec::new();
    let mut add = |case: &str, refused: &str, requested: Option<&str>, expected: Covers| {
        let raw = format!("d{:x}", cases.len() + 1);
        let deny_id = format!("{raw}{}", "0".repeat(32 - raw.len()));
        let deny = DenyPayload::encode(DenyInput {
            deny_id,
            issuer: ISSUER.into(),
            computers: DenyComputers::Fleet,
            rows: vec![DenyRowInput {
                holder: DenyHolder::Project {
                    project_root: refused.into(),
                },
                subject: DenySubject {
                    kind: SubjectKind::Ability,
                    id: "browser".into(),
                },
                resource: None,
                actions: None,
            }],
        })
        .unwrap();
        let request = AccessRequest {
            agent_id: "agent-cedar",
            project_root: requested,
            subject: RequestedSubject {
                kind: SubjectKind::Ability,
                id: "browser",
            },
            resource: None,
            action_id: "browser.browse",
        };
        assert_eq!(covers(&deny, &request), expected, "{case}");
        let payload: Value = serde_json::from_slice(deny.canonical_bytes()).unwrap();
        cases.push(json!({
            "case": case,
            "rows": payload["rows"],
            "request": request,
            "covers": expected,
        }));
    };

    for (case, refused, requested, expected) in [
        (
            "windows-same-folder",
            r"C:\Src\App",
            Some(r"C:\Src\App"),
            Yes,
        ),
        (
            "windows-small-drive-letter-and-other-case",
            r"C:\Src\App",
            Some(r"c:\src\app"),
            Yes,
        ),
        (
            "windows-request-in-upper-case",
            r"C:\Src\App",
            Some(r"C:\SRC\APP"),
            Yes,
        ),
        (
            "windows-share-in-other-case",
            r"\\Server\share\Demo",
            Some(r"\\server\SHARE\demo"),
            Yes,
        ),
        (
            "windows-whole-drive-with-small-letter",
            r"C:\",
            Some(r"c:\"),
            Yes,
        ),
        (
            "windows-other-folder",
            r"C:\Src\App",
            Some(r"C:\Src\Other"),
            No,
        ),
        (
            "windows-other-folder-small-letter",
            r"C:\Src\App",
            Some(r"c:\src\other"),
            No,
        ),
        (
            "windows-other-drive",
            r"C:\Src\App",
            Some(r"D:\src\app"),
            No,
        ),
        (
            "windows-folder-below-the-project",
            r"C:\Src\App",
            Some(r"C:\Src\App\sub"),
            No,
        ),
        (
            "windows-folder-below-small-letter",
            r"C:\Src\App",
            Some(r"c:\src\app\sub"),
            No,
        ),
        (
            "whole-drive-does-not-cover-subfolders",
            r"C:\",
            Some(r"C:\demo"),
            No,
        ),
        ("slash-same-folder", "/work/demo", Some("/work/demo"), Yes),
        ("slash-other-case", "/work/demo", Some("/work/Demo"), No),
        (
            "slash-capital-letter-differs",
            "/Src/App",
            Some("/src/App"),
            No,
        ),
        (
            "slash-trailing-slash-differs",
            "/work/demo",
            Some("/work/demo/"),
            No,
        ),
        (
            "slash-dot-dot-is-not-repaired",
            "/work/demo",
            Some("/work/x/../demo"),
            No,
        ),
        (
            "windows-refusal-with-slash-request",
            r"C:\work\demo",
            Some("/work/demo"),
            No,
        ),
        (
            "slash-refusal-with-windows-request",
            "/work/demo",
            Some(r"c:\work\demo"),
            No,
        ),
        (
            "windows-request-without-folder",
            r"C:\Src\App",
            None,
            CannotTell,
        ),
        (
            "request-small-drive-with-dot-dot",
            r"C:\Src\App",
            Some(r"c:\src\..\app"),
            CannotTell,
        ),
        (
            "request-trailing-backslash",
            r"C:\Src\App",
            Some(r"C:\Src\App\"),
            CannotTell,
        ),
        (
            "request-forward-slashes",
            r"C:\Src\App",
            Some("C:/src/app"),
            CannotTell,
        ),
        (
            "request-device-prefix",
            r"C:\Src\App",
            Some(r"\\?\C:\Src\App"),
            CannotTell,
        ),
        (
            "request-colon-in-part",
            r"C:\Src\App",
            Some(r"C:\Src\App:notes"),
            CannotTell,
        ),
        (
            "request-relative-folder",
            r"C:\Src\App",
            Some(r"src\app"),
            CannotTell,
        ),
        ("request-empty-folder", "/work/demo", Some(""), CannotTell),
    ] {
        add(case, refused, requested, expected);
    }

    let mut distinct = BTreeSet::new();
    for case in &cases {
        assert!(distinct.insert(case["case"].to_string()), "{case}");
    }
    cases
}
