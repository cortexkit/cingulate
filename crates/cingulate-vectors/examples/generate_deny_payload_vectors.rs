use std::{collections::BTreeSet, fs, path::PathBuf};

use cingulate_grant::{
    covers, render_deny, resource_label, AccessRequest, Covers, DenyAction, DenyComputers,
    DenyHolder, DenyInput, DenyPayload, DenyRecordFacts, DenyRowInput, DenySubject, Name, Names,
    RequestedResource, RequestedSubject, Resource, ResourceKind, SubjectKind,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const CORPUS: &str = "deny-payload-v1";
const A: &str = "deadbeef100000000000000000000000";
const B: &str = "deadbeef200000000000000000000000";
const PROJECT: &str = "/work/garden";

use Covers::{CannotTell, No, Yes};
use ResourceKind::{Account, Email, Folder, Host, MailDomain, Repository, Target, Website};

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(args.is_empty() || args == ["--check"]);
    let check = !args.is_empty();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors")
        .join(CORPUS);
    let files = [
        ("README.md", fs::read(root.join("README.md")).unwrap()),
        (
            "covers.json",
            formatted(json!({"kind": CORPUS, "cases": covers_cases()})),
        ),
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
        } else if name != "README.md" {
            fs::write(path, bytes).unwrap();
        }
    }
    println!(
        "{} 5 {CORPUS} vector files",
        if check { "Checked" } else { "Generated" }
    );
}

fn formatted(value: Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
    bytes.push(b'\n');
    bytes
}

fn agent(id: &str) -> DenyHolder {
    DenyHolder::Agent {
        agent_id: id.into(),
    }
}

fn project() -> DenyHolder {
    DenyHolder::Project {
        project_root: PROJECT.into(),
    }
}

fn place(kind: ResourceKind, key: &str) -> Resource {
    Resource {
        kind,
        key: key.into(),
        label: resource_label(kind, key).unwrap_or_else(|| key.into()),
    }
}

fn row(
    holder: DenyHolder,
    (kind, id): (SubjectKind, &str),
    resource: Option<Resource>,
    actions: Option<&[(&str, &str)]>,
) -> DenyRowInput {
    DenyRowInput {
        holder,
        subject: DenySubject {
            kind,
            id: id.into(),
        },
        resource,
        actions: actions.map(|actions| {
            actions
                .iter()
                .map(|(id, label)| DenyAction {
                    id: (*id).into(),
                    label: (*label).into(),
                })
                .collect()
        }),
    }
}

const GMAIL: (SubjectKind, &str) = (SubjectKind::Connection, "mail-1");
const NOTES: (SubjectKind, &str) = (SubjectKind::Connection, "notes");
const BROWSER: (SubjectKind, &str) = (SubjectKind::Ability, "browser");
const BOT: (SubjectKind, &str) = (SubjectKind::Bot, "github_app:20418");
const SECRET: (SubjectKind, &str) = (SubjectKind::Secret, "github-token");
const SEND: &[(&str, &str)] = &[("mail.send", "Send email")];

fn input(rows: Vec<DenyRowInput>) -> DenyInput {
    DenyInput {
        deny_id: "d0".repeat(16),
        issuer: "example-guard".into(),
        computers: DenyComputers::Fleet,
        rows,
    }
}

fn names() -> Names {
    let named = |id: &str, name: &str, source: &str| {
        (
            id.into(),
            Name {
                name: name.into(),
                source: source.into(),
            },
        )
    };
    Names {
        computers: [
            named(A, "Studio computer", "paired"),
            named(B, "Studio computer", "fleet"),
        ]
        .into(),
        agents: [named("agent-cedar", "Cedar", "directory")].into(),
        projects: [named(PROJECT, "Garden", "directory")].into(),
        packages: Default::default(),
        subjects: [
            named("mail-1", "Gmail", "catalog"),
            named("notes", "Example Notes", "catalog"),
            named("github_app:20418", "Example bot", "catalog"),
        ]
        .into(),
    }
}

/// Each case with the sentences expected with full names.
fn cases() -> Vec<(&'static str, DenyInput, Vec<String>)> {
    let lines = |lines: &[&str]| lines.iter().map(|line| (*line).to_owned()).collect();
    let every = || DenyHolder::EveryAgent;
    let cedar = || agent("agent-cedar");
    let mut listed = input(vec![row(cedar(), NOTES, None, None)]);
    listed.computers = DenyComputers::Listed(vec![B.into(), A.into()]);
    let many: Vec<(String, String)> = (1..=9)
        .map(|i| {
            (
                format!("mail.move-{i}"),
                format!("Move email with attachments to folder number {i}"),
            )
        })
        .collect();
    let many: Vec<_> = many
        .iter()
        .map(|(id, label)| (id.as_str(), label.as_str()))
        .collect();
    vec![
        (
            "every-agent-one-address",
            input(vec![row(
                every(),
                GMAIL,
                Some(place(Email, "exact:press@example.com")),
                Some(SEND),
            )]),
            lines(&["No Fonso may send email with Gmail to press@example.com."]),
        ),
        (
            "email-keys-and-several-actions",
            input(vec![
                row(
                    cedar(),
                    GMAIL,
                    Some(place(Email, "domain:example.com")),
                    Some(SEND),
                ),
                row(
                    cedar(),
                    GMAIL,
                    Some(place(Email, "anyone")),
                    Some(&[
                        ("mail.send", "Send email"),
                        ("mail.forward", "Forward email"),
                        ("mail.reply", "Reply"),
                    ]),
                ),
                row(cedar(), GMAIL, Some(place(Email, "domain:example.org")), None),
            ]),
            lines(&[
                "Cedar may not forward email, reply or send email with Gmail to anyone.",
                "Cedar may not send email with Gmail to anyone at example.com.",
                "Cedar may not email anyone at example.org with Gmail.",
            ]),
        ),
        (
            "website-keys-without-actions",
            input(vec![
                row(every(), BROWSER, Some(place(Website, "domain:example.com")), None),
                row(every(), BROWSER, Some(place(Website, "site:https://www.example.org")), None),
                row(every(), BROWSER, Some(place(Website, "site:http://www.example.net:8080")), None),
                row(cedar(), BROWSER, Some(place(Website, "public")), None),
                row(cedar(), NOTES, Some(place(Website, "domain:example.com")), None),
            ]),
            lines(&[
                "Cedar may not open any public website.",
                "Cedar may not open example.com and everything below it with Example Notes.",
                "No Fonso may open example.com and everything below it.",
                "No Fonso may open www.example.net.",
                "No Fonso may open www.example.org.",
            ]),
        ),
        (
            "website-with-actions",
            input(vec![
                row(
                    cedar(),
                    BROWSER,
                    Some(place(Website, "site:https://www.example.com")),
                    Some(&[("browser.browse", "Browse")]),
                ),
                row(cedar(), BROWSER, None, Some(&[("browser.upload", "Upload files")])),
            ]),
            lines(&[
                "Cedar may not upload files.",
                "Cedar may not browse on www.example.com.",
            ]),
        ),
        (
            "whole-subjects",
            input(vec![
                row(every(), BROWSER, None, None),
                row(cedar(), NOTES, None, None),
                row(cedar(), SECRET, None, None),
                row(project(), NOTES, None, None),
            ]),
            lines(&[
                "Cedar may not use Example Notes.",
                "Cedar may not use Secret github-token.",
                "No Fonso may use Browser.",
                "No Fonso in Garden may use Example Notes.",
            ]),
        ),
        (
            "other-resources",
            input(vec![
                row(
                    project(),
                    BOT,
                    Some(place(Repository, "github:example-org/demo")),
                    Some(&[("github.issues.close", "Close issues")]),
                ),
                row(every(), BOT, Some(place(Account, "acct-42")), None),
            ]),
            lines(&[
                "No Fonso may use Example bot on acct-42.",
                "No Fonso in Garden may close issues with Example bot on github:example-org/demo.",
            ]),
        ),
        (
            "listed-computers",
            listed,
            lines(&["Cedar may not use Example Notes."]),
        ),
        (
            "line-leaves-out-labels",
            input(vec![row(
                every(),
                GMAIL,
                Some(place(Email, "exact:press@example.com")),
                Some(&many),
            )]),
            lines(&["No Fonso may move email with attachments to folder number 1, move email with attachments to folder number 2, move email with attachments to folder number 3, move email with attachments to folder number 4, move email with attachments to folder number 5, move email with attachments to folder number 6, move email with attachments to folder number 7 or 2 others with Gmail to press@example.com."]),
        ),
    ]
}

fn record(payload: &DenyPayload) -> Value {
    json!({
        "id": payload.deny_id(), "issuer": payload.issuer(), "computers": payload.computers(),
        "payload_digest": payload.payload_digest(),
    })
}

fn valid() -> Vec<Value> {
    cases()
        .into_iter()
        .map(|(case, input, expected)| {
            let encoded = DenyPayload::encode(input).unwrap();
            let payload = DenyPayload::decode(
                encoded.canonical_bytes(),
                DenyRecordFacts {
                    id: encoded.deny_id(),
                    issuer: encoded.issuer(),
                    computers: encoded.computers(),
                    payload_digest: &encoded.payload_digest(),
                },
            )
            .unwrap();
            assert_eq!(payload, encoded);
            let card = render_deny(&payload, &names());
            let lines: Vec<_> = card.rows.into_iter().map(|row| row.line).collect();
            assert_eq!(lines, expected, "{case}");
            let renders: Vec<_> = [("full", names()), ("empty", Names::default())]
                .into_iter()
                .map(|(mode, names)| {
                    json!({
                        "mode": mode,
                        "names": names,
                        "card_jcs": serde_jcs::to_string(&render_deny(&payload, &names)).unwrap(),
                    })
                })
                .collect();
            json!({
                "case": case,
                "payload_utf8": std::str::from_utf8(payload.canonical_bytes()).unwrap(),
                "record": record(&payload),
                "renders": renders,
            })
        })
        .collect()
}

fn refusals() -> Vec<Value> {
    let payload = DenyPayload::encode(input(vec![row(
        agent("agent-cedar"),
        GMAIL,
        Some(place(Email, "domain:example.com")),
        Some(&[("mail.read", "Read email"), ("mail.send", "Send email")]),
    )]))
    .unwrap();
    let base: Value = serde_json::from_slice(payload.canonical_bytes()).unwrap();
    let facts = record(&payload);
    let mut cases = Vec::new();
    // The record names the edited ID, issuer and computers, so that their own
    // form is what gets refused.
    let mut edited = |case: &str, body: &Value, field: &str| {
        let mut record = facts.clone();
        for (member, source) in [("id", "deny_id"), ("issuer", "issuer")] {
            if body[source].is_string() {
                record[member] = body[source].clone();
            }
        }
        let strings = |ids: &Vec<Value>| ids.iter().all(Value::is_string);
        if body["computers"] == "fleet" || body["computers"].as_array().is_some_and(strings) {
            record["computers"] = body["computers"].clone();
        }
        let bytes = serde_jcs::to_vec(body).unwrap();
        cases.push(refusal(case, &bytes, record, "invalid_field", field));
    };

    let action = &base["rows"][0]["actions"][0];
    for (case, pointer, value, field) in [
        (
            "permission-kind",
            "/kind",
            json!("grant-payload/v1"),
            "kind",
        ),
        ("later-kind", "/kind", json!("deny-payload/v2"), "kind"),
        ("malformed-deny-id", "/deny_id", json!("ABCDEF"), "deny_id"),
        ("deny-id-is-a-number", "/deny_id", json!(1), "deny_id"),
        (
            "malformed-issuer",
            "/issuer",
            json!("Example_Guard"),
            "issuer",
        ),
        (
            "other-word-for-computers",
            "/computers",
            json!("all"),
            "computers",
        ),
        (
            "fleet-in-a-list",
            "/computers",
            json!(["fleet"]),
            "computers[0]",
        ),
        ("no-computers", "/computers", json!([]), "computers"),
        (
            "too-many-computers",
            "/computers",
            json!(vec![A; 65]),
            "computers",
        ),
        (
            "wrong-computer-type",
            "/computers",
            json!([1]),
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
        ("no-rows", "/rows", json!([]), "rows"),
        (
            "too-many-rows",
            "/rows",
            json!(vec![base["rows"][0].clone(); 65]),
            "rows",
        ),
        (
            "duplicate-row",
            "/rows",
            json!(vec![base["rows"][0].clone(); 2]),
            "rows[1]",
        ),
        (
            "package-holder",
            "/rows/0/holder",
            json!({"kind":"package","name":"example.tools"}),
            "rows[0].holder.kind",
        ),
        (
            "computer-holder",
            "/rows/0/holder",
            json!({"kind":"computer"}),
            "rows[0].holder.kind",
        ),
        (
            "automation-holder",
            "/rows/0/holder",
            json!({"kind":"flow"}),
            "rows[0].holder.kind",
        ),
        (
            "every-agent-with-an-id",
            "/rows/0/holder",
            json!({"kind":"every_agent","agent_id":"agent-cedar"}),
            "rows[0].holder.agent_id",
        ),
        (
            "agent-with-workers",
            "/rows/0/holder",
            json!({"kind":"agent","agent_id":"agent-cedar","workers":false}),
            "rows[0].holder.workers",
        ),
        (
            "relative-project-root",
            "/rows/0/holder",
            json!({"kind":"project","project_root":"garden"}),
            "rows[0].holder.project_root",
        ),
        (
            "unknown-subject",
            "/rows/0/subject/kind",
            json!("service"),
            "rows[0].subject.kind",
        ),
        (
            "bot-slug",
            "/rows/0/subject",
            json!({"kind":"bot","id":"github_app:demo-bot"}),
            "rows[0].subject.id",
        ),
        (
            "secret-with-destination",
            "/rows/0/subject",
            json!({"kind":"secret","id":"github-token","destination":{}}),
            "rows[0].subject.destination",
        ),
        (
            "secret-with-resource",
            "/rows/0/subject",
            json!({"kind":"secret","id":"github-token"}),
            "rows[0].resource",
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
            json!("phone"),
            "rows[0].resource.kind",
        ),
        (
            "email-key-in-upper-case",
            "/rows/0/resource/key",
            json!("domain:Example.com"),
            "rows[0].resource.key",
        ),
        (
            "email-with-its-own-label",
            "/rows/0/resource/label",
            json!("example.com"),
            "rows[0].resource.label",
        ),
        (
            "no-actions",
            "/rows/0/actions",
            json!([]),
            "rows[0].actions",
        ),
        (
            "null-actions",
            "/rows/0/actions",
            Value::Null,
            "rows[0].actions",
        ),
        (
            "too-many-actions",
            "/rows/0/actions",
            json!(vec![action.clone(); 33]),
            "rows[0].actions",
        ),
        (
            "unsorted-actions",
            "/rows/0/actions",
            json!([{"id":"b","label":"B"},{"id":"a","label":"A"}]),
            "rows[0].actions[1].id",
        ),
        (
            "duplicate-action",
            "/rows/0/actions",
            json!([action, action]),
            "rows[0].actions[1].id",
        ),
        (
            "action-id-too-long",
            "/rows/0/actions/0/id",
            json!("a".repeat(129)),
            "rows[0].actions[0].id",
        ),
        (
            "action-label-with-line-break",
            "/rows/0/actions/0/label",
            json!("Read\nemail"),
            "rows[0].actions[0].label",
        ),
    ] {
        let mut body = base.clone();
        *body.pointer_mut(pointer).unwrap() = value;
        edited(case, &body, field);
    }
    // No member can allow, replace, end or decide anything.
    for (case, pointer, member, value, field) in [
        ("decision", "", "decision", json!("use"), "decision"),
        ("replaces", "", "replaces", json!([]), "replaces"),
        ("expiry", "", "expires_at_ms", Value::Null, "expires_at_ms"),
        (
            "grant-id",
            "",
            "grant_id",
            json!("d0".repeat(16)),
            "grant_id",
        ),
        (
            "effect-of-a-row",
            "/rows/0",
            "effect",
            json!("deny"),
            "rows[0].effect",
        ),
        ("groups", "/rows/0", "groups", json!([]), "rows[0].groups"),
        (
            "methods",
            "/rows/0",
            "methods",
            json!(["GET"]),
            "rows[0].methods",
        ),
        (
            "effect-of-an-action",
            "/rows/0/actions/0",
            "effect",
            json!("read"),
            "rows[0].actions[0].effect",
        ),
        (
            "definition-digest",
            "/rows/0/actions/0",
            "definition_digest",
            json!("d7".repeat(32)),
            "rows[0].actions[0].definition_digest",
        ),
    ] {
        let mut body = base.clone();
        body.pointer_mut(pointer).unwrap()[member] = value;
        edited(&format!("member-{case}"), &body, field);
    }
    for (case, pointer, member, field) in [
        ("kind", "", "kind", "kind"),
        ("deny-id", "", "deny_id", "deny_id"),
        ("issuer", "", "issuer", "issuer"),
        ("computers", "", "computers", "computers"),
        ("rows", "", "rows", "rows"),
        ("holder", "/rows/0", "holder", "rows[0].holder"),
        ("subject", "/rows/0", "subject", "rows[0].subject"),
        (
            "label",
            "/rows/0/resource",
            "label",
            "rows[0].resource.label",
        ),
    ] {
        let mut body = base.clone();
        let object = body.pointer_mut(pointer).unwrap().as_object_mut().unwrap();
        object.remove(member).unwrap();
        edited(&format!("missing-{case}"), &body, field);
    }
    let mut unsorted = base.clone();
    let mut later = base["rows"][0].clone();
    later["holder"]["agent_id"] = json!("agent-zinnia");
    unsorted["rows"].as_array_mut().unwrap().insert(0, later);
    edited("unsorted-rows", &unsorted, "rows[1]");

    let bytes = payload.canonical_bytes();
    let mut trailing = bytes.to_vec();
    trailing.push(b'\n');
    let duplicate = format!(
        "{{\"kind\":\"deny-payload/v1\",{}",
        &std::str::from_utf8(bytes).unwrap()[1..]
    );
    for (case, bytes, code) in [
        ("malformed-json", b"{".as_slice(), "invalid_json"),
        ("invalid-utf8", b"\"\xff\"", "invalid_json"),
        ("whitespace-at-the-end", &trailing, "payload_not_canonical"),
        (
            "duplicate-json-member",
            duplicate.as_bytes(),
            "payload_not_canonical",
        ),
        ("over-size-limit", &vec![b' '; 65_537], "payload_too_large"),
    ] {
        let mut refused = refusal(case, bytes, facts.clone(), code, "$");
        if case == "over-size-limit" {
            refused.as_object_mut().unwrap().remove("payload_utf8");
            refused["payload_repeat"] = json!({"utf8": " ", "count": bytes.len()});
        }
        cases.push(refused);
    }
    for (case, member, value, code, field) in [
        (
            "digest-mismatch",
            "payload_digest",
            json!("00".repeat(32)),
            "payload_digest_mismatch",
            "payload_digest",
        ),
        (
            "deny-id-mismatch",
            "id",
            json!("d1".repeat(16)),
            "deny_id_mismatch",
            "deny_id",
        ),
        (
            "issuer-mismatch",
            "issuer",
            json!("other-guard"),
            "issuer_mismatch",
            "issuer",
        ),
        (
            "fleet-but-listed-in-the-record",
            "computers",
            json!([A]),
            "computers_mismatch",
            "computers",
        ),
    ] {
        let mut other = facts.clone();
        other[member] = value;
        cases.push(refusal(case, bytes, other, code, field));
    }
    let mut listed = base.clone();
    listed["computers"] = json!([A]);
    for (case, computers) in [
        ("listed-but-fleet-in-the-record", json!("fleet")),
        ("other-list-in-the-record", json!([B])),
    ] {
        let mut record = facts.clone();
        record["computers"] = computers;
        let bytes = serde_jcs::to_vec(&listed).unwrap();
        cases.push(refusal(
            case,
            &bytes,
            record,
            "computers_mismatch",
            "computers",
        ));
    }
    cases
}

fn refusal(case: &str, bytes: &[u8], mut record: Value, code: &str, field: &str) -> Value {
    if code != "payload_digest_mismatch" {
        record["payload_digest"] = json!(format!("{:x}", Sha256::digest(bytes)));
    }
    let computers = if record["computers"] == "fleet" {
        DenyComputers::Fleet
    } else {
        DenyComputers::Listed(serde_json::from_value(record["computers"].clone()).unwrap())
    };
    let error = DenyPayload::decode(
        bytes,
        DenyRecordFacts {
            id: record["id"].as_str().unwrap(),
            issuer: record["issuer"].as_str().unwrap(),
            computers: &computers,
            payload_digest: record["payload_digest"].as_str().unwrap(),
        },
    )
    .expect_err(case);
    assert_eq!((error.code, error.field.as_str()), (code, field), "{case}");
    let mut vector = json!({"case": case, "record": record, "refusal": error});
    match std::str::from_utf8(bytes) {
        Ok(text) => vector["payload_utf8"] = json!(text),
        Err(_) => {
            let hex = bytes.iter().map(|byte| format!("{byte:02x}"));
            vector["payload_hex"] = json!(hex.collect::<String>());
        }
    }
    vector
}

fn covers_cases() -> Vec<Value> {
    let mut cases = Vec::new();
    let mut add = |case: String, rows: Vec<DenyRowInput>, request: AccessRequest<'_>, expected| {
        let deny = DenyPayload::encode(input(rows)).unwrap();
        assert_eq!(covers(&deny, &request), expected, "{case}");
        let payload: Value = serde_json::from_slice(deny.canonical_bytes()).unwrap();
        cases.push(json!({
            "case": case, "rows": payload["rows"], "request": request, "covers": expected,
        }));
    };
    let request = AccessRequest {
        agent_id: "agent-cedar",
        project_root: Some(PROJECT),
        subject: RequestedSubject {
            kind: GMAIL.0,
            id: GMAIL.1,
        },
        resource: Some(RequestedResource {
            kind: Email,
            key: "exact:boss@example.org",
        }),
        action_id: "mail.send",
    };
    let every = || DenyHolder::EveryAgent;
    let boss = || Some(place(Email, "exact:boss@example.org"));
    let elsewhere = Some("/work/orchard");

    for (case, holder, project_root, expected) in [
        ("holder-every-agent", every(), Some(PROJECT), Yes),
        (
            "holder-same-agent",
            agent("agent-cedar"),
            Some(PROJECT),
            Yes,
        ),
        (
            "holder-other-agent",
            agent("agent-maple"),
            Some(PROJECT),
            No,
        ),
        (
            "holder-agent-id-in-another-case",
            agent("Agent-Cedar"),
            Some(PROJECT),
            No,
        ),
        ("holder-same-project", project(), Some(PROJECT), Yes),
        ("holder-other-project", project(), elsewhere, No),
        (
            "holder-folder-below-the-project",
            project(),
            Some("/work/garden/beds"),
            No,
        ),
        (
            "holder-project-but-request-names-none",
            project(),
            None,
            CannotTell,
        ),
    ] {
        let request = AccessRequest {
            project_root,
            ..request
        };
        add(
            case.into(),
            vec![row(holder, GMAIL, boss(), Some(SEND))],
            request,
            expected,
        );
    }
    for (case, subject, actions, expected) in [
        ("subject-and-action-same", GMAIL, Some(SEND), Yes),
        ("subject-other-id", NOTES, Some(SEND), No),
        (
            "subject-other-kind",
            (SubjectKind::Package, "mail-1"),
            Some(SEND),
            No,
        ),
        (
            "action-not-listed",
            GMAIL,
            Some(&[("mail.read", "Read email")][..]),
            No,
        ),
        (
            "action-one-of-several",
            GMAIL,
            Some(&[("mail.read", "Read email"), ("mail.send", "Send email")][..]),
            Yes,
        ),
        ("action-every-one", GMAIL, None, Yes),
    ] {
        add(
            case.into(),
            vec![row(every(), subject, boss(), actions)],
            request,
            expected,
        );
    }

    let no_target = AccessRequest {
        resource: None,
        ..request
    };
    let odd_target = AccessRequest {
        resource: Some(RequestedResource {
            kind: Email,
            key: "exact:\"the boss\"@example.org",
        }),
        ..request
    };
    let no_project = AccessRequest {
        project_root: None,
        ..request
    };
    for (case, rows, request, expected) in [
        (
            "resource-absent-in-the-deny",
            vec![row(every(), GMAIL, None, Some(SEND))],
            request,
            Yes,
        ),
        (
            "resource-absent-in-both",
            vec![row(every(), GMAIL, None, None)],
            no_target,
            Yes,
        ),
        (
            "resource-absent-in-the-deny-and-unreadable-in-the-request",
            vec![row(every(), GMAIL, None, None)],
            odd_target,
            Yes,
        ),
        (
            "resource-absent-in-the-request",
            vec![row(every(), GMAIL, boss(), None)],
            no_target,
            CannotTell,
        ),
        (
            "one-part-says-no-although-the-resource-is-absent",
            vec![row(every(), NOTES, boss(), None)],
            no_target,
            No,
        ),
        (
            "one-part-says-no-although-the-project-is-absent",
            vec![row(
                project(),
                GMAIL,
                Some(place(Email, "anyone")),
                Some(&[("mail.read", "Read email")]),
            )],
            no_project,
            No,
        ),
        (
            "two-rows-one-covers",
            vec![
                row(agent("agent-maple"), GMAIL, None, None),
                row(
                    every(),
                    GMAIL,
                    Some(place(Email, "domain:example.org")),
                    None,
                ),
            ],
            request,
            Yes,
        ),
        (
            "two-rows-one-covers-and-one-cannot-tell",
            vec![
                row(every(), GMAIL, Some(place(Folder, "shared-reports")), None),
                row(every(), GMAIL, boss(), None),
            ],
            request,
            Yes,
        ),
        (
            "two-rows-one-cannot-tell",
            vec![
                row(every(), GMAIL, Some(place(Folder, "shared-reports")), None),
                row(every(), NOTES, None, None),
            ],
            request,
            CannotTell,
        ),
        (
            "two-rows-none-covers",
            vec![
                row(agent("agent-maple"), GMAIL, None, None),
                row(every(), NOTES, None, None),
            ],
            request,
            No,
        ),
    ] {
        add(case.into(), rows, request, expected);
    }

    let mut resource =
        |refused: (ResourceKind, &str), requested: (ResourceKind, &str), expected| {
            let case = format!(
                "{} {} / {} {}",
                refused.0.as_str(),
                refused.1,
                requested.0.as_str(),
                requested.1
            );
            let rows = vec![row(
                every(),
                BROWSER,
                Some(place(refused.0, refused.1)),
                None,
            )];
            let request = AccessRequest {
                agent_id: "agent-cedar",
                project_root: None,
                subject: RequestedSubject {
                    kind: BROWSER.0,
                    id: BROWSER.1,
                },
                resource: Some(RequestedResource {
                    kind: requested.0,
                    key: requested.1,
                }),
                action_id: "browser.browse",
            };
            add(case, rows, request, expected);
        };

    for (refused, requested, expected) in [
        // Which addresses may be one mailbox.
        ("exact:boss@example.org", "exact:boss@example.org", Yes),
        ("exact:boss@example.org", "exact:BOSS@Example.ORG", Yes),
        ("exact:boss@example.org", "exact:boss+x@example.org", Yes),
        (
            "exact:Boss+first@example.org",
            "exact:boss+x+y@example.org",
            Yes,
        ),
        (
            "exact:boss+first@example.org",
            "exact:boss@example.org",
            Yes,
        ),
        ("exact:boss@example.org", "exact:b.oss@example.org", No),
        ("exact:boss@example.org", "exact:boss2+boss@example.org", No),
        (
            "exact:boss@example.org",
            "exact:boss+x@mail.example.org",
            No,
        ),
        ("exact:boss@mail.example.org", "exact:boss@example.org", No),
        ("exact:b.oss@gmail.com", "exact:bo.ss@gmail.com", Yes),
        ("exact:b.oss@gmail.com", "exact:boss+x@googlemail.com", Yes),
        ("exact:boss@proton.me", "exact:b-oss@protonmail.ch", Yes),
        ("exact:the.boss@yandex.ru", "exact:the-boss@ya.ru", Yes),
        ("exact:the.boss@yandex.ru", "exact:theboss@yandex.ru", No),
        (
            "exact:boss@googlemail.com",
            "exact:B.O.S.S+x@Gmail.com",
            Yes,
        ),
        ("exact:boss@gmail.com", "exact:boss2@gmail.com", No),
        ("exact:boss@gmail.com", "exact:b.oss@mail.gmail.com", No),
        // Everyone at a domain.
        ("domain:example.org", "exact:boss@example.org", Yes),
        ("domain:example.org", "exact:Boss+x@Mail.Example.org", Yes),
        ("domain:mail.example.org", "exact:boss@example.org", No),
        ("domain:example.org", "exact:boss@notexample.org", No),
        (
            "domain:example.org",
            "exact:boss@example.org.example.com",
            No,
        ),
        ("domain:example.org", "exact:example.org@example.com", No),
        ("domain:gmail.com", "exact:boss@googlemail.com", Yes),
        ("domain:yandex.com", "exact:boss@ya.ru", Yes),
        ("domain:googlemail.com", "exact:boss@gmail.com", Yes),
        (
            "domain:googlemail.com",
            "exact:boss@mail.googlemail.com",
            Yes,
        ),
        // Everyone.
        ("anyone", "exact:boss@example.org", Yes),
        // A request that doesn't name one address in a readable form.
        ("anyone", "exact:\"the boss\"@example.org", CannotTell),
        ("anyone", "anyone", CannotTell),
        ("domain:example.org", "domain:example.org", CannotTell),
        ("domain:example.org", "exact:boss@example.org.", CannotTell),
        (
            "exact:boss@example.org",
            "exact:böss@example.org",
            CannotTell,
        ),
        // Its domain is certain, though.
        ("exact:boss@example.org", "exact:böss@example.com", No),
        ("domain:example.org", "exact:böss@example.org", Yes),
        ("anyone", "exact:böss@example.org", Yes),
        (
            "exact:boss@example.org",
            "exact:Boss <boss@example.org>",
            CannotTell,
        ),
        (
            "exact:boss@example.org",
            "exact:boss@example.org,ben@example.com",
            CannotTell,
        ),
        ("exact:boss@example.org", "exact:boss@localhost", CannotTell),
        (
            "exact:boss@example.org",
            "exact:boss@[192.0.2.10]",
            CannotTell,
        ),
        ("exact:boss@example.org", "exact:boss", CannotTell),
        ("exact:boss@example.org", "boss@example.org", CannotTell),
        ("exact:boss@example.org", "", CannotTell),
    ] {
        resource((Email, refused), (Email, requested), expected);
    }

    let domain = "domain:example.com";
    let site = "site:https://www.example.com";
    for (refused, requested, expected) in [
        // A domain and everything below it.
        (domain, "site:https://example.com", Yes),
        (domain, "site:https://www.example.com", Yes),
        (domain, "site:http://a.b.example.com:8080", Yes),
        (domain, "site:HTTPS://WWW.Example.COM", Yes),
        (domain, "site:https://www.example.com.", Yes),
        (domain, "site:https://example.com.:8443", Yes),
        (domain, "site:https://example.com:443", Yes),
        (domain, "site:https://notexample.com", No),
        (domain, "site:https://example.com.example.org", No),
        (domain, "site:https://example.org", No),
        (
            "domain:mail.example.com",
            "site:https://www.example.com",
            No,
        ),
        ("domain:mail.example.com", "site:https://example.com", No),
        // Exactly one host, whatever the scheme or port.
        (site, "site:https://www.example.com", Yes),
        (site, "site:http://www.example.com:8080", Yes),
        (site, "site:https://WWW.example.com.", Yes),
        (
            "site:http://www.example.com:8080",
            "site:https://www.example.com",
            Yes,
        ),
        (site, "site:https://example.com", No),
        (site, "site:https://a.www.example.com", No),
        (site, "site:https://www.example.org", No),
        ("public", "site:https://www.example.com", Yes),
        // A request that doesn't name one site in a readable form.
        ("public", "public", CannotTell),
        (domain, "domain:example.com", CannotTell),
        (site, "https://www.example.com", CannotTell),
        (site, "", CannotTell),
    ] {
        resource((Website, refused), (Website, requested), expected);
    }
    // Hosts that aren't domains: none lies below a domain, and only some can be
    // public websites.
    for (requested, below_a_domain, public) in [
        ("site:http://localhost", No, No),
        ("site:http://localhost:3000", No, No),
        ("site:http://LOCALHOST.:3000", No, No),
        ("site:http://app.localhost:3000", No, No),
        ("site:http://127.0.0.1:3000", No, No),
        ("site:http://127.9.8.7", No, No),
        ("site:http://[::1]:3000", No, No),
        ("site:http://[::ffff:127.0.0.1]", No, No),
        ("site:http://192.168.1.5", No, CannotTell),
        ("site:https://192.0.2.10:8443", No, CannotTell),
        ("site:https://[2001:db8::1]", No, CannotTell),
        ("site:http://router", No, CannotTell),
        ("site:http://router.:8080", No, CannotTell),
        ("site:http://0x7f.1", CannotTell, CannotTell),
        ("site:http://127.1", CannotTell, CannotTell),
        ("site:http://2130706433", CannotTell, CannotTell),
        ("site:http://127.0.0.01", CannotTell, CannotTell),
        ("site:https://www.example.org..", CannotTell, CannotTell),
        ("site:https://www.example.org/", CannotTell, CannotTell),
        ("site:https:\\\\www.example.org", CannotTell, CannotTell),
        (
            "site:https://www.example.org\\@example.net",
            CannotTell,
            CannotTell,
        ),
        ("site:https:/www.example.org", CannotTell, CannotTell),
        ("site:https://www.exam ple.org", CannotTell, CannotTell),
        ("site:https://anna@www.example.org", CannotTell, CannotTell),
        ("site:https://www.example.org:0", CannotTell, CannotTell),
        ("site:https://www.example.org:", CannotTell, CannotTell),
        ("site:https://bücher.example", CannotTell, CannotTell),
        ("site:https://exam_ple.org", CannotTell, CannotTell),
        ("site:ftp://www.example.org", CannotTell, CannotTell),
        ("site:www.example.org", CannotTell, CannotTell),
    ] {
        for (refused, expected) in [
            (site, below_a_domain),
            (domain, below_a_domain),
            ("public", public),
        ] {
            resource((Website, refused), (Website, requested), expected);
        }
    }

    let demo = "github:example-org/demo";
    for (refused, requested, expected) in [
        ((Repository, demo), (Repository, demo), Yes),
        (
            (Repository, demo),
            (Repository, "github:example-org/tools"),
            No,
        ),
        (
            (Repository, demo),
            (Repository, "github:Example-Org/Demo"),
            CannotTell,
        ),
        ((Account, "acct-42"), (Account, "acct-42"), Yes),
        ((Account, "acct-42"), (Account, "acct-43"), No),
        ((Account, "acct-42"), (Account, ""), CannotTell),
        (
            (MailDomain, "example.org"),
            (MailDomain, "example.org"),
            Yes,
        ),
        (
            (MailDomain, "example.org"),
            (MailDomain, "example.com"),
            CannotTell,
        ),
        ((Host, "www.example.com"), (Host, "www.example.com"), Yes),
        ((Host, "www.example.com"), (Host, "example.com"), CannotTell),
        ((Folder, "reports"), (Folder, "reports"), Yes),
        ((Folder, "reports"), (Folder, "photos"), CannotTell),
        ((Target, "sandbox"), (Target, "sandbox"), Yes),
        ((Target, "sandbox"), (Target, "release"), CannotTell),
        (
            (Email, "domain:example.org"),
            (MailDomain, "example.org"),
            CannotTell,
        ),
        (
            (MailDomain, "example.org"),
            (Email, "exact:boss@example.org"),
            CannotTell,
        ),
        ((Website, "public"), (Host, "www.example.com"), CannotTell),
        (
            (Website, domain),
            (Email, "exact:boss@example.com"),
            CannotTell,
        ),
    ] {
        resource(refused, requested, expected);
    }

    let mut distinct = BTreeSet::new();
    for case in &cases {
        assert!(
            distinct.insert(case["case"].to_string()),
            "{}",
            case["case"]
        );
    }
    cases
}
