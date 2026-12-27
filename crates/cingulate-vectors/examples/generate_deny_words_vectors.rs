use std::{collections::BTreeSet, fs, path::PathBuf};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use cingulate_grant::{
    deny_words, render_deny, resource_label, DenyAction, DenyComputers, DenyHolder, DenyInput,
    DenyPayload, DenyRowInput, DenySubject, Name, Names, Resource, ResourceKind, SubjectKind,
};
use cortexkit_fleet_records::{encode_container, signing_input, Computers, Deny, Record, Signer};
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const CORPUS: &str = "deny-words-v1";
const COMPUTER: &str = "0000000000000000000000000000000a";
const FLEET: &str = "example-fleet";
const NOW_MS: u64 = 1_767_225_600_000;

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--list"] {
        print!("{}", cingulate_grant::causes::list().to_json());
        return;
    }
    assert!(args.is_empty() || args == ["--check"]);
    let check = !args.is_empty();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors")
        .join(CORPUS);
    let mut vectors = serde_json::to_vec_pretty(&vectors()).unwrap();
    vectors.push(b'\n');
    let files = [
        ("README.md", fs::read(root.join("README.md")).unwrap()),
        ("vectors.json", vectors),
    ];
    let sums = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect::<String>();
    if check {
        let actual: BTreeSet<_> = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        let expected = ["README.md", "vectors.json", "SHA256SUMS"]
            .map(str::to_owned)
            .into();
        assert_eq!(actual, expected, "{CORPUS} directory entries");
    }
    for (name, bytes) in files.into_iter().chain([("SHA256SUMS", sums.into_bytes())]) {
        let path = root.join(name);
        if check {
            assert_eq!(fs::read(path).unwrap(), bytes, "{CORPUS}/{name}");
        } else if name != "README.md" {
            fs::write(path, bytes).unwrap();
        }
    }
    println!(
        "{} 3 {CORPUS} vector files",
        if check { "Checked" } else { "Generated" }
    );
}

const MAIL: (SubjectKind, &str) = (SubjectKind::Connection, "mail-1");
const BOT: (SubjectKind, &str) = (SubjectKind::Bot, "github_app:42");
const BROWSER: (SubjectKind, &str) = (SubjectKind::Ability, "browser");
const CEDAR: &str = "agent-cedar";
const GARDEN: &str = "/work/garden";

fn vectors() -> Value {
    let named = |id: &str, name: &str, source: &str| {
        (
            id.into(),
            Name {
                name: name.into(),
                source: source.into(),
            },
        )
    };
    let names = Names {
        agents: [named(CEDAR, "Cedar", "directory")].into(),
        projects: [named(GARDEN, "garden", "directory")].into(),
        subjects: [
            named(MAIL.1, "Gmail", "catalog"),
            named(BOT.1, "Example bot", "catalog"),
        ]
        .into(),
        ..Names::default()
    };
    // A public fixture key, never for a real computer.
    let signing_key = SigningKey::from_bytes(&[42; 32]);
    let signer = Signer::Computer {
        box_id: COMPUTER.into(),
    };
    let cases: Vec<_> = rows()
        .into_iter()
        .enumerate()
        .map(|(index, (case, row))| {
            let payload = DenyPayload::encode(DenyInput {
                deny_id: format!("{:032x}", index + 1),
                issuer: "example-guard".into(),
                computers: DenyComputers::Fleet,
                rows: vec![row],
            })
            .unwrap();
            let record = Record::Deny(Deny {
                id: payload.deny_id().into(),
                issuer: payload.issuer().into(),
                fleet_id: FLEET.into(),
                computers: Computers::Fleet,
                payload_digest: payload.payload_digest(),
                issued_at_ms: NOW_MS,
            });
            let signature = signing_key.sign(&signing_input(&record, &signer));
            let signed = encode_container(
                &record,
                &signer,
                &signature.to_bytes(),
                Some(payload.canonical_bytes()),
            )
            .unwrap();
            json!({
                "case": case,
                "signed_utf8": std::str::from_utf8(&signed).unwrap(),
                "payload_utf8": std::str::from_utf8(payload.canonical_bytes()).unwrap(),
                "line": render_deny(&payload, &names).rows[0].line,
                "phrase": deny_words(&payload, &names).pop().unwrap().unwrap(),
            })
        })
        .collect();
    json!({
        "kind": CORPUS, "computer": COMPUTER, "fleet": FLEET, "now_ms": NOW_MS,
        "public_key": STANDARD.encode(signing_key.verifying_key().as_bytes()),
        "names": names, "cases": cases,
    })
}

fn rows() -> Vec<(&'static str, DenyRowInput)> {
    use ResourceKind::{Email, Repository, Website};

    let every = || DenyHolder::EveryAgent;
    let agent = || DenyHolder::Agent {
        agent_id: CEDAR.into(),
    };
    let project = || DenyHolder::Project {
        project_root: GARDEN.into(),
    };
    let address = (Email, "exact:anna@example.com");
    let mail_domain = (Email, "domain:example.com");
    let anyone = (Email, "anyone");
    let host = (Website, "site:http://www.example.com:8080");
    let site_domain = (Website, "domain:example.com");
    let public = (Website, "public");
    let repo = (Repository, "github:example-org/demo");
    let send = Some(("mail.send", "Send email"));
    let close = Some(("github.close", "Close issues"));
    let browse = Some(("browser.browse", "Browse"));
    let mut cases = Vec::new();
    let mut add = |case,
                   holder,
                   (kind, id): (SubjectKind, &str),
                   target: Option<(ResourceKind, &str)>,
                   action: Option<(&str, &str)>| {
        cases.push((
            case,
            DenyRowInput {
                holder,
                subject: DenySubject {
                    kind,
                    id: id.into(),
                },
                resource: target.map(|(kind, key)| Resource {
                    kind,
                    key: key.into(),
                    label: resource_label(kind, key).unwrap_or_else(|| "example-org/demo".into()),
                }),
                actions: action.map(|(id, label)| {
                    vec![DenyAction {
                        id: id.into(),
                        label: label.into(),
                    }]
                }),
            },
        ));
    };
    add("use-mail", every(), MAIL, None, None);
    add("use-browser", agent(), BROWSER, None, None);
    add("use-bot", project(), BOT, None, None);
    add(
        "use-browser-on-repository",
        every(),
        BROWSER,
        Some(repo),
        None,
    );
    add("use-bot-on-repository", agent(), BOT, Some(repo), None);
    add("use-mail-on-repository", project(), MAIL, Some(repo), None);
    add("email-anyone", every(), MAIL, Some(anyone), None);
    add("email-address", agent(), MAIL, Some(address), None);
    add("email-domain", project(), MAIL, Some(mail_domain), None);
    add("open-host", every(), BROWSER, Some(host), None);
    add("open-public", agent(), BROWSER, Some(public), None);
    add("open-domain", project(), BOT, Some(site_domain), None);
    add("do-browse", every(), BROWSER, None, browse);
    add("do-send", agent(), MAIL, None, send);
    add("do-close", project(), BOT, None, close);
    add(
        "do-browse-on-repository",
        every(),
        BROWSER,
        Some(repo),
        browse,
    );
    add("do-close-on-repository", agent(), BOT, Some(repo), close);
    add("do-send-on-repository", project(), MAIL, Some(repo), send);
    add("do-send-to-anyone", every(), MAIL, Some(anyone), send);
    add("do-send-to-address", agent(), MAIL, Some(address), send);
    add(
        "do-send-to-domain",
        project(),
        MAIL,
        Some(mail_domain),
        send,
    );
    add("do-browse-at-host", every(), BROWSER, Some(host), browse);
    add(
        "do-browse-at-domain",
        agent(),
        BROWSER,
        Some(site_domain),
        browse,
    );
    add(
        "do-browse-at-public",
        project(),
        BROWSER,
        Some(public),
        browse,
    );
    cases
}
