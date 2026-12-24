#[path = "../tests/support/grant_secrets_input.rs"]
#[allow(dead_code)]
mod secret_inputs;

use std::{collections::BTreeSet, fs, path::PathBuf};

use cingulate_grant::{
    permission_lines, render, resource_label, valid_row_key, Action, Decision, DenyComputers,
    DenyHolder, DenyInput, DenyPayload, DenyRowInput, DenySubject, Effect, GrantInput,
    GrantPayload, Group, Holder, Name, Names, PayloadKind, RecordFacts, Resource, ResourceKind,
    RowInput, SecretDestination, SecretKind, Subject, SubjectKind,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const CORPUS: &str = "grant-places-v1";
const ISSUED: i64 = 1_800_000_000_000;
const COMPUTER: &str = "10000000000000000000000000000000";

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
        "{} 4 {CORPUS} vector files",
        if check { "Checked" } else { "Generated" }
    );
}

fn formatted(value: Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
    bytes.push(b'\n');
    bytes
}

fn agent() -> Holder {
    Holder::Agent {
        agent_id: "agent-cedar".into(),
        workers: None,
    }
}

fn subject(kind: SubjectKind, id: &str) -> Subject {
    Subject {
        kind,
        id: id.into(),
        destination: None,
    }
}

fn browser() -> Subject {
    subject(SubjectKind::Ability, "browser")
}

fn gmail() -> Subject {
    subject(SubjectKind::Connection, "mail-1")
}

fn place(kind: ResourceKind, key: &str) -> Resource {
    Resource {
        kind,
        key: key.into(),
        label: resource_label(kind, key).unwrap(),
    }
}

fn action(id: &str, label: &str, effect: Effect) -> Action {
    Action {
        id: id.into(),
        definition_digest: "d7".repeat(32),
        label: label.into(),
        effect,
    }
}

fn browse() -> Action {
    action("browser.browse", "Browse", Effect::Change)
}

fn send() -> Action {
    action("mail.send", "Send email", Effect::Send)
}

fn row(
    holder: Holder,
    subject: Subject,
    resource: Option<Resource>,
    actions: Vec<Action>,
) -> RowInput {
    RowInput {
        holder,
        subject,
        resource,
        actions,
        groups: vec![],
        methods: None,
    }
}

fn input(rows: Vec<RowInput>) -> GrantInput {
    GrantInput {
        grant_id: "a1".repeat(16),
        issuer: "example-guard".into(),
        decision: Decision::Use,
        rows,
        computers: vec![COMPUTER.into()],
        expires_at_ms: None,
        replaces: vec![],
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
        computers: [named(COMPUTER, "Study computer", "paired")].into(),
        agents: [
            named("agent-cedar", "Cedar", "directory"),
            named("agent-A", "Cedar", "directory"),
        ]
        .into(),
        projects: [named("/work/garden", "Garden", "directory")].into(),
        packages: [named("example.tools", "Example tools", "catalog")].into(),
        subjects: [
            named("mail-1", "Gmail", "catalog"),
            named("notes", "Example Notes", "catalog"),
            named("github_app:20418", "Example bot", "catalog"),
            // The ability `browser` has a fixed name, so this one never shows.
            named("browser", "Not this name", "catalog"),
            named(
                "credential:tokenkey:appstoreconnect",
                "App Store Connect key",
                "vault",
            ),
        ]
        .into(),
    }
}

/// Each case with its payload and the sentences expected with full names.
fn cases() -> Vec<(&'static str, PayloadKind, GrantInput, Vec<String>)> {
    let lines = |lines: &[&str]| lines.iter().map(|line| (*line).to_owned()).collect();
    let websites = [
        "domain:example.com",
        "domain:xn--bcher-kva.example",
        "public",
        "site:http://www.example.com",
        "site:http://www.example.com:443",
        "site:https://www.example.com",
        "site:https://www.example.com:8443",
    ]
    .map(|key| {
        row(
            agent(),
            browser(),
            Some(place(ResourceKind::Website, key)),
            vec![browse()],
        )
    });
    let emails = [
        "anyone",
        "domain:example.com",
        "exact:Anna.B+news@example.com",
        "exact:anna@example.com",
        "exact:o'brien@example.com",
        "exact:odd%|*@example.com",
    ]
    .map(|key| {
        row(
            agent(),
            gmail(),
            Some(place(ResourceKind::Email, key)),
            vec![send()],
        )
    });
    let long_domain = format!("{}.example", vec!["a".repeat(61); 3].join("."));
    let long = row(
        agent(),
        gmail(),
        Some(place(ResourceKind::Email, &format!("domain:{long_domain}"))),
        vec![send()],
    );
    let holders = [
        Holder::Project {
            project_root: "/work/garden".into(),
        },
        Holder::Package {
            name: "example.tools".into(),
        },
        Holder::Computer,
    ]
    .map(|holder| {
        row(
            holder,
            browser(),
            Some(place(ResourceKind::Website, "domain:example.com")),
            vec![browse()],
        )
    });
    let mut groups = row(
        agent(),
        gmail(),
        Some(place(ResourceKind::Email, "domain:example.com")),
        vec![send(), action("mail.draft", "Write drafts", Effect::Change)],
    );
    groups.groups = vec![Group {
        id: "mail.read".into(),
        digest: "da".repeat(32),
        label: "Read".into(),
        effect: Effect::Read,
    }];

    let older = [
        row(
            agent(),
            subject(SubjectKind::Bot, "github_app:20418"),
            Some(Resource {
                kind: ResourceKind::Repository,
                key: "github:example-org/demo".into(),
                label: "example-org/demo".into(),
            }),
            vec![
                action("github.issues.close", "Close issues", Effect::Change),
                action("github.issues.read", "Read issues", Effect::Read),
            ],
        ),
        row(
            agent(),
            subject(SubjectKind::Connection, "notes"),
            None,
            vec![action("notes.read", "Read notes", Effect::Read)],
        ),
    ];
    let mut many_labels = row(agent(), gmail(), None, vec![]);
    many_labels.resource = Some(place(ResourceKind::Email, "exact:anna@example.com"));
    many_labels.actions = (1..=9)
        .map(|i| {
            action(
                &format!("mail.move-{i}"),
                &format!("Move email with attachments to folder number {i}"),
                Effect::Change,
            )
        })
        .collect();
    let mut many_targets = secret_inputs::agent_secret();
    many_targets.rows[0].subject.destination = Some(SecretDestination {
        kind: SecretKind::AgentApiKey,
        r#use: json!({
            "location": "authorization_bearer",
            "rules": (1..=8).map(|i| json!({
                "host": format!("server-{i}.a-rather-long-name.example.com"),
                "path_prefix": format!("/version-1/part-{i}"),
            })).collect::<Vec<_>>(),
        }),
        machine_id: None,
    });
    let secret = |name| {
        let mut served = secret_inputs::served().into_iter();
        served.find(|(case, _)| *case == name).unwrap().1
    };
    vec![
        (
            "website-keys",
            PayloadKind::V1,
            input(websites.into()),
            lines(&[
                "Cedar may browse on example.com and everything below it.",
                "Cedar may browse on xn--bcher-kva.example and everything below it.",
                "Cedar may browse on all public websites.",
                "Cedar may browse on http://www.example.com only.",
                "Cedar may browse on http://www.example.com:443 only.",
                "Cedar may browse on www.example.com only.",
                "Cedar may browse on https://www.example.com:8443 only.",
            ]),
        ),
        (
            "email-keys",
            PayloadKind::V1,
            input(emails.into()),
            lines(&[
                "Cedar may send email with Gmail to anyone.",
                "Cedar may send email with Gmail to anyone at example.com.",
                "Cedar may send email with Gmail to Anna.B+news@example.com.",
                "Cedar may send email with Gmail to anna@example.com.",
                "Cedar may send email with Gmail to o'brien@example.com.",
                "Cedar may send email with Gmail to odd%|*@example.com.",
            ]),
        ),
        (
            "label-longer-than-120-characters",
            PayloadKind::V1,
            input(vec![long]),
            vec![format!(
                "Cedar may send email with Gmail to anyone at {long_domain}."
            )],
        ),
        (
            "holders",
            PayloadKind::V1,
            input(holders.into()),
            lines(&[
                "This computer may browse on example.com and everything below it.",
                "Example tools may browse on example.com and everything below it.",
                "Everybody in Garden may browse on example.com and everything below it.",
            ]),
        ),
        (
            "version-2-with-a-group",
            PayloadKind::V2,
            input(vec![groups]),
            lines(&[
                "Cedar may read, write drafts and send email with Gmail to anyone at example.com.",
            ]),
        ),
        (
            "older-kinds",
            PayloadKind::V1,
            input(older.into()),
            lines(&[
                "Cedar may close issues and read issues with Example bot on example-org/demo.",
                "Cedar may read notes with Example Notes.",
            ]),
        ),
        (
            "older-agent-secret-with-workers",
            PayloadKind::V2,
            secret("agent-secret-with-workers"),
            lines(&["Cedar and its workers may use this secret with Secret github-token, sent only to api.github.com/repos."]),
        ),
        (
            "older-local-program",
            PayloadKind::V2,
            secret("local-program"),
            lines(&["Cedar may use this secret with Secret sudo-password, used by sudo on Study computer."]),
        ),
        (
            "older-automation-with-groups",
            PayloadKind::V2,
            secret_inputs::grouped(),
            lines(&["The automation daily-fetch may list apps and use App Store Connect key with App Store Connect key, sent only to api.appstoreconnect.apple.com/v1."]),
        ),
        (
            "line-leaves-out-labels",
            PayloadKind::V1,
            input(vec![many_labels]),
            lines(&["Cedar may move email with attachments to folder number 1, move email with attachments to folder number 2, move email with attachments to folder number 3, move email with attachments to folder number 4, move email with attachments to folder number 5, move email with attachments to folder number 6, move email with attachments to folder number 7 and 2 more with Gmail to anna@example.com."]),
        ),
        (
            "line-leaves-out-targets",
            PayloadKind::V2,
            many_targets,
            lines(&["Cedar may use this secret with Secret github-token, sent only to server-1.a-rather-long-name.example.com/version-1/part-1, server-2.a-rather-long-name.example.com/version-1/part-2, server-3.a-rather-long-name.example.com/version-1/part-3, server-4.a-rather-long-name.example.com/version-1/part-4, server-5.a-rather-long-name.example.com/version-1/part-5 and 3 more."]),
        ),
    ]
}

fn valid() -> Vec<Value> {
    cases()
        .into_iter()
        .map(|(case, kind, input, expected)| {
            let encoded = GrantPayload::encode(input, ISSUED).unwrap();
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
            assert_eq!(payload.kind(), kind, "{case}");
            for row in payload.rows() {
                assert!(valid_row_key(row.row_key()), "{case}: {}", row.row_key());
            }
            assert_eq!(permission_lines(&payload, &names()), expected, "{case}");
            let renders: Vec<_> = [("full", names()), ("empty", Names::default())]
                .into_iter()
                .map(|(mode, names)| {
                    let card = render(&payload, &names);
                    for row in &card.rows {
                        if row.subject.id == "browser" {
                            assert_eq!(row.subject.name, "Browser");
                            assert_eq!(row.subject.name_source, "fixed");
                        }
                    }
                    json!({
                        "mode": mode,
                        "names": names,
                        "card_jcs": serde_jcs::to_string(&card).unwrap(),
                        "lines": permission_lines(&payload, &names),
                    })
                })
                .collect();
            json!({
                "case": case,
                "payload_utf8": std::str::from_utf8(bytes).unwrap(),
                "record": record(encoded.grant_id(), encoded.computers(), &digest),
                "renders": renders,
            })
        })
        .collect()
}

fn record(id: &str, computers: &[String], digest: &str) -> Value {
    json!({
        "id": id, "computers": computers, "payload_digest": digest, "issued_at_ms": ISSUED,
    })
}

fn refusals() -> Vec<Value> {
    let payload = |kind, key| {
        let row = row(agent(), browser(), Some(place(kind, key)), vec![browse()]);
        let payload = GrantPayload::encode(input(vec![row]), ISSUED).unwrap();
        serde_json::from_slice::<Value>(payload.canonical_bytes()).unwrap()
    };
    let website = payload(ResourceKind::Website, "domain:example.com");
    let email = payload(ResourceKind::Email, "exact:anna@example.com");
    let mut cases = Vec::new();

    let too_long = "a".repeat(64);
    let long = format!("{}.example", vec!["a".repeat(61); 4].join("."));
    // A host that isn't a domain is refused in every key that names one.
    for (case, host) in [
        ("empty", ""),
        ("one-label", "example"),
        ("localhost", "localhost"),
        ("below-localhost", "app.localhost"),
        ("dot-at-the-end", "example.com."),
        ("dot-at-the-start", ".example.com"),
        ("empty-label", "www..example.com"),
        ("upper-case", "Example.com"),
        ("space", "exam ple.com"),
        ("not-ascii", "bücher.example"),
        ("underscore", "exam_ple.com"),
        ("hyphen-at-the-start", "-www.example.com"),
        ("hyphen-at-the-end", "www-.example.com"),
        ("label-of-64-characters", &format!("{too_long}.example")),
        ("domain-of-255-characters", &long),
        ("wildcard", "*.example.com"),
        ("percent-escape", "%65xample.com"),
        ("ipv4-address", "192.0.2.10"),
        ("short-ipv4-address", "127.1"),
        ("hexadecimal-ipv4-address", "0x7f.1"),
        ("number-as-last-label", "example.1"),
        ("ipv6-address", "[2001:db8::1]"),
        ("user-info", "anna@example.com"),
        ("path", "example.com/"),
        ("backslash", "example.com\\"),
        ("query", "example.com?a"),
        ("fragment", "example.com#a"),
    ] {
        for (name, base, prefix) in [
            ("website-domain", &website, "domain:"),
            ("website-site", &website, "site:https://"),
            ("email-domain", &email, "domain:"),
            ("email-address", &email, "exact:boss@"),
        ] {
            refuse_key(
                &mut cases,
                base,
                format!("{name}-{case}"),
                &format!("{prefix}{host}"),
            );
        }
    }
    for (case, origin) in [
        ("missing-slash", "https:/www.example.com"),
        ("missing-slashes", "https:www.example.com"),
        ("extra-slash", "https:///www.example.com"),
        ("backslashes", "https:\\\\www.example.com"),
        ("no-scheme", "www.example.com"),
        ("upper-case-scheme", "HTTPS://www.example.com"),
        ("other-scheme", "ftp://www.example.com"),
        ("space-before", " https://www.example.com"),
        ("default-port-https", "https://www.example.com:443"),
        ("default-port-http", "http://www.example.com:80"),
        ("empty-port", "https://www.example.com:"),
        ("port-zero", "https://www.example.com:0"),
        ("port-with-leading-zero", "https://www.example.com:08443"),
        ("port-too-large", "https://www.example.com:65536"),
        ("port-with-sign", "https://www.example.com:+8443"),
        ("path-after-port", "https://www.example.com:8443/"),
    ] {
        refuse_key(
            &mut cases,
            &website,
            format!("website-{case}"),
            &format!("site:{origin}"),
        );
    }
    let long_address = format!("exact:{}@example.com", "a".repeat(243));
    for (case, key) in [
        ("without-local-part", "exact:@example.com"),
        ("without-at", "exact:anna"),
        ("two-ats", "exact:anna@b@example.com"),
        ("quoted", "exact:\"anna b\"@example.com"),
        ("double-quote", "exact:anna\"b@example.com"),
        ("space", "exact:an na@example.com"),
        ("not-ascii", "exact:änna@example.com"),
        ("comma", "exact:anna,ben@example.com"),
        ("semicolon", "exact:anna;ben@example.com"),
        ("with-name", "exact:Anna <anna@example.com>"),
        ("of-255-characters", &long_address),
        ("without-prefix", "anna@example.com"),
        ("public", "public"),
        ("anyone-in-upper-case", "Anyone"),
    ] {
        refuse_key(&mut cases, &email, format!("email-{case}"), key);
    }
    for (case, key) in [
        ("without-prefix", "example.com"),
        ("anyone", "anyone"),
        ("public-in-upper-case", "Public"),
        ("exact", "exact:https://www.example.com"),
    ] {
        refuse_key(&mut cases, &website, format!("website-{case}"), key);
    }
    for (case, base, key, label) in [
        (
            "website-label-of-a-domain",
            &website,
            "domain:example.com",
            "example.com",
        ),
        ("website-label-empty", &website, "domain:example.com", ""),
        (
            "website-label-of-a-site",
            &website,
            "site:https://www.example.com",
            "https://www.example.com only",
        ),
        (
            "website-label-of-http",
            &website,
            "site:http://www.example.com",
            "www.example.com only",
        ),
        (
            "website-label-of-public",
            &website,
            "public",
            "All public websites",
        ),
        (
            "email-label-of-an-address",
            &email,
            "exact:anna@example.com",
            "Anna",
        ),
        (
            "email-label-in-another-case",
            &email,
            "exact:Anna@example.com",
            "anna@example.com",
        ),
        (
            "email-label-of-a-domain",
            &email,
            "domain:example.com",
            "example.com",
        ),
        ("email-label-of-anyone", &email, "anyone", "everyone"),
    ] {
        let mut body = base.clone();
        body["rows"][0]["resource"]["key"] = json!(key);
        body["rows"][0]["resource"]["label"] = json!(label);
        refuse(&mut cases, case.into(), &body, "rows[0].resource.label");
    }
    let mut every_agent = website.clone();
    every_agent["rows"][0]["holder"] = json!({"kind": "every_agent"});
    refuse(
        &mut cases,
        "holder-of-a-deny".into(),
        &every_agent,
        "rows[0].holder.kind",
    );
    let deny = DenyPayload::encode(DenyInput {
        deny_id: "a1".repeat(16),
        issuer: "example-guard".into(),
        computers: DenyComputers::Listed(vec![COMPUTER.into()]),
        rows: vec![DenyRowInput {
            holder: DenyHolder::EveryAgent,
            subject: DenySubject {
                kind: SubjectKind::Ability,
                id: "browser".into(),
            },
            resource: None,
            actions: None,
        }],
    })
    .unwrap();
    let deny = serde_json::from_slice(deny.canonical_bytes()).unwrap();
    refuse(&mut cases, "a-deny-payload".into(), &deny, "grant_id");
    cases
}

fn refuse_key(cases: &mut Vec<Value>, base: &Value, case: String, key: &str) {
    let mut body = base.clone();
    body["rows"][0]["resource"]["key"] = json!(key);
    refuse(cases, case, &body, "rows[0].resource.key");
}

fn refuse(cases: &mut Vec<Value>, case: String, body: &Value, field: &str) {
    let bytes = serde_jcs::to_vec(body).unwrap();
    let digest = format!("{:x}", Sha256::digest(&bytes));
    let id = "a1".repeat(16);
    let computers = [COMPUTER.to_owned()];
    let refusal = GrantPayload::decode(
        &bytes,
        RecordFacts {
            id: &id,
            computers: &computers,
            payload_digest: &digest,
            issued_at_ms: ISSUED,
        },
    )
    .expect_err(&case);
    assert_eq!(
        (refusal.code, refusal.field.as_str()),
        ("invalid_field", field),
        "{case}"
    );
    cases.push(json!({
        "case": case,
        "payload_utf8": String::from_utf8(bytes).unwrap(),
        "record": record(&id, &computers, &digest),
        "refusal": refusal,
    }));
}
