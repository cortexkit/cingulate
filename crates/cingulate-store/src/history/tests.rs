use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cingulate_decode::{CardSignatures, ConsentRequest, GrantSignature, SignedThings, CARD_KINDS};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::*;
use crate::{
    storage_descriptor, test_support::ScratchDir, AccessAnswer, AccessIdentity, AnswerOutcome,
    AnswerProvenance, CardPicksAnswer, ConfigPlanAnswer, ConfigPlanAnswerRoute, ConsentStore,
    GrantApproval, PersonCheck, PresenceProof, RequestIdentity, ScopeIdentity, Subject,
    MIGRATION_NAMESPACE, RETENTION_MS,
};

mod about;
mod card_words;
mod completeness;
mod delete;
mod kinds;
mod lifts;
mod migration;
mod options;
mod read;

const PHONE: &str = "0123456789abcdef0123456789abcdef";
/// The smallest text with the form of a signature, which is all that Approvals
/// checks: a DER-encoded sequence of two integers.
const SIGNATURE: &str = "MAYCAQECAQE";

/// Sign a choice as an app does: one entry for one record, and one signature
/// over the sorted digests for several.
fn sign_things(things: &SignedThings<'_>) -> CardSignatures {
    let signer = "ab".repeat(32);
    let params = if let [(grant_id, _)] = things.records.as_slice() {
        json!({"grantSignatures":
            [{"grant_id":grant_id,"signer":signer,"signature_b64url":SIGNATURE}]})
    } else {
        let mut digests: Vec<_> = things
            .records
            .iter()
            .map(|(_, entry)| {
                let record = URL_SAFE_NO_PAD.decode(&entry.record_b64url).unwrap();
                format!("{:x}", Sha256::digest(record))
            })
            .collect();
        digests.sort();
        json!({"grantListSignature":
            {"signer":signer,"digests":digests,"signature_b64url":SIGNATURE}})
    };
    CardSignatures::parse(&params, things).unwrap()
}

struct Scratch {
    store: Option<ConsentStore>,
    root: ScratchDir,
}

impl Scratch {
    fn new() -> Self {
        let mut scratch = Self {
            root: ScratchDir::new("cingulate-history"),
            store: None,
        };
        scratch.reopen(1000);
        scratch
    }

    fn reopen(&mut self, now: i64) {
        drop(self.store.take());
        let descriptor = storage_descriptor(None, self.root.path().to_str().unwrap());
        let opened = ConsentStore::open_with_number_floor(&descriptor, now, Arc::new(|| 0));
        self.store = Some(opened.unwrap().0);
    }

    fn db(&self) -> &ConsentStore {
        self.store.as_ref().unwrap()
    }

    fn sql(&self, sql: &str) {
        self.db().read(|conn| Ok(conn.execute_batch(sql)?)).unwrap();
    }

    fn file(&self, params: Value) -> String {
        let request = ConsentRequest::decode(params).unwrap();
        self.db()
            .create(&identity(), request, 1000)
            .unwrap()
            .record
            .elicitation_id
    }

    /// Every row, oldest first: id, time, Fonso, by a person, entry.
    fn rows(&self) -> Vec<(String, i64, Option<String>, bool, Value)> {
        self.db()
            .read(|conn| {
                let mut query = conn.prepare(
                    "SELECT elicitation_id,answered_at_ms,agent_id,by_person,entry_json \
                     FROM answer_history ORDER BY seq",
                )?;
                let rows = query.query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        serde_json::from_str(&row.get::<_, String>(4)?).unwrap(),
                    ))
                })?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .unwrap()
    }

    fn entry(&self, id: &str) -> Value {
        let mut found = self.rows();
        found.retain(|row| row.0 == id);
        assert_eq!(found.len(), 1, "{id} needs exactly one entry");
        found.remove(0).4
    }

    /// Every entry as an app gets it, newest first, without any name.
    fn shown(&self) -> Vec<Value> {
        let page = self.db().history(HistoryFilter::default(), None, 100);
        let entries = page.unwrap().entries.into_iter();
        entries
            .map(|entry| entry.show(&HistoryNames::default()))
            .collect()
    }

    /// Answer on this computer, as its app does.
    fn answer(&self, id: &str, choice: &str, now: i64) -> crate::Result<AnswerOutcome> {
        let here = AnswerProvenance {
            device: None,
            surface: Some("operator_app"),
        };
        self.db()
            .answer_with_card_picks(
                id,
                choice,
                here,
                None,
                None,
                CardPicksAnswer::default(),
                now,
            )
            .map(|answer| answer.value)
    }

    fn ask(&self, scope_kind: &str, call: &str, change: impl FnOnce(&mut Value)) -> String {
        let mut request = json!({"kind":"tool_permission","call_key":call,"tool":"bash",
            "operation":"exec","paths":["/Users/zoe/garden"],"command":"npm test",
            "reason":"Runs the tests.","args_hash":"hash","pattern":"/Users/zoe/garden/**",
            "head_policy":"allow"});
        change(&mut request);
        let scope = |reference: &str, agent: Option<&str>| ScopeIdentity {
            scope_ref: reference.into(),
            scope_epoch: 1,
            agent_id: agent.map(str::to_owned),
        };
        let worker = scope_kind == "worker";
        let identity = AccessIdentity {
            principal: "reserved:aft".into(),
            asker: scope("asker", (!worker).then_some("agent-cedar")),
            scope_owner: Some("reserved:prefrontal".into()),
            scope_kind: scope_kind.into(),
            harness: "test".into(),
            head: worker.then(|| scope("head", Some("agent-cedar"))),
            project: Some("garden".into()),
            worker_title: None,
        };
        self.db()
            .access_create(
                identity,
                AccessRequest::decode(request).unwrap(),
                None,
                Default::default(),
                1000,
            )
            .unwrap()
            .record
            .elicitation_id
    }
}

fn identity() -> RequestIdentity {
    RequestIdentity {
        owner: "owner".into(),
        requester: "reserved:callosum".into(),
        subject: Subject {
            agent_id: Some("agent-cedar".into()),
            head_agent_id: "agent-cedar".into(),
            label: "Cedar in project garden".into(),
            via_worker: true,
            worker_title: Some("Water the beds".into()),
            federated: None,
        },
        resolved_name: None,
        asker: None,
        head: None,
        quick_session: false,
        project_id: None,
    }
}

fn sample(path: &str, pointer: &str) -> Value {
    let path = format!("{}/../../test-vectors/{path}", env!("CARGO_MANIFEST_DIR"));
    let file: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    file.pointer(pointer)
        .unwrap_or_else(|| panic!("{path} has no {pointer}"))
        .clone()
}

fn consent() -> Value {
    sample("elicitation-request-v1/valid/app-grant-once.json", "")
}

fn person(via: Option<&str>, answer: &str) -> AccessAnswer {
    AccessAnswer {
        via: via.map(str::to_owned),
        surface: "user".into(),
        principal: "reserved:callosum".into(),
        answer: answer.into(),
        note: Some("a note that only the Fonso reads".into()),
        answered_by: None,
    }
}

fn fonso(answer: &str) -> AccessAnswer {
    AccessAnswer {
        via: None,
        surface: "head".into(),
        principal: "reserved:prefrontal".into(),
        answer: answer.into(),
        note: Some("a note that only the worker reads".into()),
        answered_by: Some(ScopeIdentity {
            scope_ref: "head".into(),
            scope_epoch: 1,
            agent_id: Some("agent-cedar".into()),
        }),
    }
}

#[test]
fn a_permission_request_says_who_answered_and_from_where() {
    let f = Scratch::new();
    let phone = f.ask("head", "phone", |_| {});
    let here = f.ask("head", "here", |request| {
        request["operation"] = json!("read");
        request.as_object_mut().unwrap().remove("command");
        request["require_presence"] = json!(true);
    });
    let own = f.ask("worker", "worker", |_| {});
    f.db()
        .access_answer_with_presence(
            &phone,
            person(None, "deny"),
            Some(PHONE),
            Default::default(),
            PersonCheck::NotAsked,
            1001,
        )
        .unwrap();
    f.db()
        .access_answer_with_presence(
            &here,
            person(Some("operator_app"), "allow_scope"),
            None,
            crate::AccessAnswerSurface {
                operator: true,
                folder_choice: false,
            },
            PersonCheck::Passed,
            1002,
        )
        .unwrap();
    f.db()
        .access_answer(&own, fonso("allow_once"), 1003)
        .unwrap();

    let rows = f.rows();
    let columns: Vec<_> = rows
        .iter()
        .map(|row| (row.0.as_str(), row.1, row.2.as_deref(), row.3))
        .collect();
    let cedar = Some("agent-cedar");
    assert_eq!(
        columns,
        [
            (phone.as_str(), 1001, cedar, true),
            (here.as_str(), 1002, cedar, true),
            (own.as_str(), 1003, cedar, false),
        ]
    );
    assert_eq!(
        rows[0].4["answered_by"],
        json!({"kind":"person","device":PHONE})
    );
    assert_eq!(
        rows[1].4["answered_by"],
        json!({"kind":"person","surface":"operator_app","verified":true})
    );
    assert_eq!(
        rows[2].4,
        json!({
            "v": 1,
            "kind": "tool_permission",
            "summary": "Run: npm test",
            "requester": "reserved:aft",
            "subject": {"agent_id":"agent-cedar","head_agent_id":"agent-cedar",
                "label":"agent-cedar in project garden","via_worker":true,"project":"garden"},
            "title": "Worker permission",
            "prompt": "A Fonso wants to run: npm test",
            "facts": [
                {"label":"Folder","value":"/Users/zoe/garden"},
                {"label":"Command","value":"npm test","code":true},
                {"label":"Reason","value":"Runs the tests."},
            ],
            "choice": {"id":"allow_once","label":"Allow once","effect":"grant"},
            "answered_by": {"kind":"fonso","agent_id":"agent-cedar"},
            "said": {
                "summary":{"c":"run_command","v":{"command":"npm test","more":false}},
                "facts":[
                    {"l":{"c":"folder"}}, {"l":{"c":"command"}}, {"l":{"c":"reason"}},
                ],
            },
        })
    );
    assert_eq!(rows[0].4["choice"]["label"], "Don't allow");
    assert_eq!(
        rows[1].4["choice"]["label"],
        "Always allow reading everything in /Users/zoe/garden"
    );
}

/// A Fonso can pass the question on and still say no itself while it waits.
#[test]
fn a_request_that_a_fonso_passed_on_names_whoever_answered() {
    let f = Scratch::new();
    let passed_on = |call| {
        let id = f.ask("worker", call, |_| {});
        f.db().access_answer(&id, fonso("escalate"), 1001).unwrap();
        id
    };
    let (by_person, by_fonso) = (passed_on("a"), passed_on("b"));
    assert!(f.rows().is_empty(), "passing it on is no answer");
    f.db()
        .access_answer(&by_person, person(None, "allow_once"), 1002)
        .unwrap();
    f.db()
        .access_answer(&by_fonso, fonso("deny"), 1003)
        .unwrap();
    assert_eq!(f.entry(&by_person)["answered_by"], json!({"kind":"person"}));
    assert_eq!(
        f.entry(&by_fonso)["answered_by"],
        json!({"kind":"fonso","agent_id":"agent-cedar"})
    );
    for row in f.rows() {
        assert!(!row.4.to_string().contains("a note"), "{}", row.4);
    }
}

#[test]
fn the_summary_of_a_request_says_what_it_would_do() {
    for (change, expected) in [
        (
            json!({"command":"\n  make garden\nmake tea\n"}),
            "Run: make garden…",
        ),
        (
            json!({"operation":"read","command":null,"paths":["/Users/zoe/garden/plan.md"]}),
            "Read /Users/zoe/garden/plan.md",
        ),
        (
            json!({"operation":"write","command":null,
                "paths":["/Users/zoe/garden/a","/Users/zoe/garden/b","/Users/zoe/garden/c/d"]}),
            "Change 3 files or folders in /Users/zoe/garden",
        ),
        (
            json!({"operation":"read","command":null,"paths":[]}),
            "Read a file",
        ),
        (
            // Only on Windows can two files have no folder in common.
            json!({"operation":"write","command":null,"paths":["C:\\garden\\a","D:\\garden\\b"]}),
            "Change 2 files or folders",
        ),
    ] {
        let f = Scratch::new();
        let id = f.ask("head", "call", |request| {
            for (key, value) in change.as_object().unwrap() {
                request[key] = value.clone();
            }
        });
        f.db()
            .access_answer(&id, person(None, "deny"), 1001)
            .unwrap();
        let entry = f.entry(&id);
        assert_eq!(entry["summary"], expected);
        completeness::assert_complete(&entry, 0);
    }
}

#[test]
fn a_retained_macos_answer_keeps_the_program_and_folder() {
    let f = Scratch::new();
    let id = f.ask("head", "macos", |request| {
        *request = json!({"kind":"macos_permission","folder":"/protected","program":"Terminal","steps":"Open System Settings"});
    });
    // macOS cards are now informational, but the history can compose a retained answer.
    let mut record = f.db().access_get(&id).unwrap().unwrap();
    record.state = "settled".into();
    record.settled_at_ms = Some(1001);
    record.outcome = Some("deny".into());
    let entry = super::request(&record).unwrap();
    let entry = serde_json::from_str(&entry.entry_json).unwrap();
    completeness::assert_complete(&entry, 0);
    assert_eq!(
        entry["said"],
        json!({
            "summary":{"c":"let_program_use_folder","v":{"program":"Terminal","folder":"/protected"}},
            "facts":[{"l":{"c":"folder"}},{"l":{"c":"reason"}}],
        })
    );
}

#[test]
fn nothing_is_written_when_nobody_answered() {
    let f = Scratch::new();
    let mut short = consent();
    short["expires_in_ms"] = json!(10);
    let expired = f.file(short);
    let withdrawn = f.file(consent());
    f.db().withdraw("owner", &withdrawn, 1001).unwrap();
    f.db().sweep(1010).unwrap();
    assert_eq!(
        f.db().get_phone(&expired, 1010).unwrap().unwrap().state,
        State::Expired
    );

    let taken_back = f.ask("head", "a", |_| {});
    f.db()
        .access_withdraw("reserved:aft", &taken_back, 1011)
        .unwrap();
    let fonso_gone = f.ask("worker", "b", |_| {});
    f.db().access_head_gone(&fonso_gone, 1011).unwrap().unwrap();
    let asker_gone = f.ask("head", "c", |_| {});
    let asker = f
        .db()
        .access_get(&asker_gone)
        .unwrap()
        .unwrap()
        .identity
        .asker;
    f.db()
        .access_asker_gone(&asker_gone, &asker, 1011)
        .unwrap()
        .unwrap();
    assert_eq!(f.rows(), []);
}

/// Neither may exist without the other, whichever write fails.
#[test]
fn an_answer_and_its_entry_are_written_together() {
    let f = Scratch::new();
    let approve = |id: &str, now| {
        let signature = GrantSignature::parse(Some(
            &json!({"signer":"ab".repeat(32),"signature_b64url":SIGNATURE}),
        ))
        .unwrap();
        f.db()
            .approve_grant(id, AnswerProvenance::default(), &signature, now)
            .map(|answer| answer.value)
    };
    let card = f.file(sample("grant-card-v2/cases.json", "/cases/2/file/params"));
    let request = f.ask("head", "a", |_| {});
    let allow = |now| {
        f.db()
            .access_answer(&request, person(None, "allow_once"), now)
    };
    // The entry fails first, and then a write that comes after it.
    for (table, condition) in [
        ("answer_history", "1"),
        ("grant_card_outbox", "1"),
        ("access_notices", "NEW.purpose='settled'"),
    ] {
        f.sql(&format!(
            "CREATE TRIGGER broken BEFORE INSERT ON {table} WHEN {condition} \
             BEGIN SELECT RAISE(ABORT,'broken'); END"
        ));
        if table != "access_notices" {
            assert!(approve(&card, 1001).is_err(), "{table}");
        }
        if table != "grant_card_outbox" {
            assert!(allow(1001).is_err(), "{table}");
        }
        f.sql("DROP TRIGGER broken");
        assert_eq!(f.rows(), [], "{table}");
        let waiting = f.db().get_phone(&card, 1001).unwrap().unwrap();
        assert_eq!(waiting.state, State::Pending, "{table}");
        assert!(f.db().access_get(&request).unwrap().unwrap().pending());
    }
    assert!(matches!(
        approve(&card, 1002).unwrap(),
        AnswerOutcome::Answered(_)
    ));
    assert!(allow(1003).unwrap().unwrap().changed);
    assert_eq!(f.rows().len(), 2);
}

#[test]
fn an_answer_sent_again_or_too_late_changes_nothing() {
    let f = Scratch::new();
    let card = f.file(consent());
    f.answer(&card, "allow_once", 1001).unwrap();
    let request = f.ask("head", "a", |_| {});
    f.db()
        .access_answer(&request, person(None, "allow_once"), 1002)
        .unwrap();
    let before = f.rows();
    assert_eq!(before.len(), 2);
    assert!(matches!(
        f.answer(&card, "allow_once", 1003).unwrap(),
        AnswerOutcome::AlreadyAnswered(_)
    ));
    assert!(matches!(
        f.answer(&card, "deny", 1003).unwrap(),
        AnswerOutcome::Conflict(_)
    ));
    for answer in ["allow_once", "deny"] {
        let again = f.db().access_answer(&request, person(None, answer), 1003);
        assert!(!again.unwrap().unwrap().changed);
    }
    assert_eq!(f.rows(), before);
}

#[test]
fn a_settings_card_that_opens_again_has_no_entry_until_its_next_answer() {
    let f = Scratch::new();
    let id = f.file(sample(
        "config-plan-files-v1/phone-approve.json",
        "/filing/params",
    ));
    let answer = |choice: &str, round, now| {
        let statement = URL_SAFE_NO_PAD.encode(r#"{"v":"ck-config-consent/v3"}"#);
        let signed = choice == "approve";
        let answer = ConfigPlanAnswer {
            choice,
            route: Some(ConfigPlanAnswerRoute::Paired(PHONE)),
            statement: signed.then_some(statement.as_str()),
            signature: signed.then_some(SIGNATURE),
            expected_round: round,
        };
        let answered = f.db().answer_config_plan(&id, answer, now).unwrap().value;
        assert!(matches!(answered, AnswerOutcome::Answered(_)));
    };
    answer("approve", 0, 1001);
    assert_eq!(f.entry(&id)["choice"]["id"], "approve");
    f.db()
        .report_unverified("owner", &id, 1, "signature", 1002)
        .unwrap();
    assert_eq!(f.rows(), []);
    answer("decline", 1, 1003);
    assert_eq!(f.entry(&id)["choice"]["id"], "decline");
    assert_eq!(f.rows()[0].1, 1003);
}

#[test]
fn an_entry_stays_after_the_card_is_deleted() {
    let f = Scratch::new();
    let id = f.file(consent());
    f.answer(&id, "allow_once", 1001).unwrap();
    let before = f.rows();
    let content = || -> Option<Option<String>> {
        f.db()
            .read(|conn| {
                Ok(rusqlite::OptionalExtension::optional(conn.query_row(
                    "SELECT record_json FROM elicitation_records WHERE elicitation_id=?1",
                    [&id],
                    |row| row.get(0),
                ))?)
            })
            .unwrap()
    };
    f.db().sweep(1001 + RETENTION_MS).unwrap();
    assert_eq!(content(), Some(None));
    assert_eq!(f.rows(), before);
    f.db().sweep(1001 + crate::CLOSED_RETENTION_MS).unwrap();
    assert_eq!(content(), None);
    assert_eq!(f.rows(), before);
}

#[test]
fn a_removed_permission_names_the_installed_module_even_without_a_label() {
    let f = Scratch::new();
    for (label, expected) in [
        (None, "key-guard"),
        (Some("key-guard"), "key-guard"),
        (Some("Key Guard"), "Key Guard (key-guard)"),
    ] {
        let all_computers = label.is_none();
        let place = match all_computers {
            true => "all_computers",
            false => "this_computer",
        };
        let mut row = json!({"holder":{"kind":"installed_module", "module_id":"key-guard"}, "scope_label":"Change messages", "subject_label":"Mail"});
        if let Some(name) = label {
            row["holder"]["label"] = json!(name);
        }
        f.db()
            .record_removed_permission(
                HistoryPermission {
                    exception: None,
                    row: Some(&row),
                    module: "Agent Coordination",
                    module_id: "prefrontal",
                    all_computers,
                },
                HistoryPerson::default(),
                1001,
            )
            .unwrap();
        assert_eq!(f.shown()[0]["subject"]["label"], expected);
        assert_eq!(f.shown()[0]["summary"], "Revoked · Mail · Change messages");
        let rows = f.rows();
        let entry = &rows.last().unwrap().4;
        completeness::assert_complete(entry, 0);
        assert_eq!(
            entry["said"],
            json!({
                "summary":{"c":"history_revoked", "v":{"detail":1,"more":0,"filed":false,"about":0}},
                "details":[
                    {"l":{"c":"about"}}, {"l":{"c":"permission"}},
                    {"l":{"c":"kept_by"},"p":[{"c":"module_name","v":{"module":{"id":"prefrontal","name":"Agent Coordination"}}}]},
                    {"l":{"c":"revoked_on"},"p":[{"c":place}]},
                ],
            })
        );
    }
}

/// A title with both texts says so in other languages, too, and a sentence that names
/// its thing already isn't repeated.
#[test]
fn a_removed_permission_says_what_it_was_about_once() {
    let f = Scratch::new();
    let row = |about: &str, text: &str| {
        json!({"subject_label":about,"scope_label":text,"holder":{"kind":"operator"},
            "words":{"subject_label":"as_written","scope_label":"as_written"}})
    };
    let pair = |a: (&str, &str), b: (&str, &str)| vec![row(a.0, a.1), row(b.0, b.1)];
    let long = format!("Use {}", "the orchard key and ".repeat(12));
    for (rows, title, about) in [
        (
            vec![row("Key 7", "can read this credential")],
            "Revoked · Key 7 · can read this credential",
            1,
        ),
        // Every word is there, in another order and with other capitals.
        (
            vec![row(
                "Files: Write note",
                "Cedar may use “Write note” in Files",
            )],
            "Revoked · Cedar may use “Write note” in Files",
            1,
        ),
        (
            vec![row("Mail", "Send email")],
            "Revoked · Mail · Send email",
            1,
        ),
        (
            pair(("Wren", "Read and change"), ("Wren", "Start test runs")),
            "Revoked · Wren · Read and change · and 1 more",
            1,
        ),
        (
            pair(("Wren", "Read and change"), ("Birch", "Start test runs")),
            "Revoked · Read and change · and 1 more",
            0,
        ),
        (vec![row("Cedar", &long)], "", 1),
    ] {
        let removed = HistoryPermission {
            exception: None,
            row: Some(&rows[0]),
            module: "Credential Vault",
            module_id: "claustrum",
            all_computers: false,
        };
        let by = HistoryPerson::default();
        if rows.len() == 1 {
            f.db().record_removed_permission(removed, by, 1001).unwrap();
        } else {
            let all: Vec<_> = rows.iter().collect();
            f.db()
                .record_grouped_revoke(removed, &all, by, 1001)
                .unwrap();
        }
        let shown = &f.shown()[0];
        let summary = shown["summary"].as_str().unwrap();
        if title.is_empty() {
            assert!(summary.starts_with("Revoked · Cedar · Use the orchard"));
            assert!(summary.ends_with('…'), "{summary}");
        } else {
            assert_eq!(summary, title);
        }
        let lines = shown["details"].as_array().unwrap();
        let named = lines.iter().filter(|line| line["label"] == "About");
        assert_eq!(named.count(), about, "{shown:#}");
        completeness::words_english::assert_entry(shown, |_, _, _| None);
    }
}

/// A service writes each sentence of a report so that it says by itself what it's about.
#[test]
fn the_title_of_a_reported_removal_is_only_its_sentence() {
    let f = Scratch::new();
    let row = json!({"subject_label":"Key 7","scope_label":"Cedar may open the gate",
        "holder":{"kind":"operator"}});
    for rows in [vec![&row], vec![&row, &row]] {
        let removed = HistoryPermission {
            exception: None,
            row: Some(&row),
            module: "Garden Tools",
            module_id: "garden",
            all_computers: false,
        };
        let id = format!("press-{}", rows.len());
        let report = PermissionReport {
            id: &id,
            pressed: "plugin_off",
            rows: &rows,
            more: 0,
        };
        let by = HistoryPerson::default();
        f.db()
            .record_removal_report(removed, report, by, 1001)
            .unwrap();
        let shown = &f.shown()[0];
        let more = if rows.len() == 1 {
            ""
        } else {
            " · and 1 more"
        };
        assert_eq!(
            shown["summary"],
            format!("Revoked · Cedar may open the gate{more}")
        );
    }
}

#[test]
fn reported_removals_keep_the_facts_behind_their_new_words() {
    let f = Scratch::new();
    let allow = json!({"scope_label":"Send mail", "holder":{"kind":"agent", "agent_id":"cedar"}});
    let deny = json!({"scope_label":"Read mail", "holder":{"kind":"agent", "agent_id":"cedar"}, "effect":"deny"});
    for (pressed, words) in [
        ("plugin_off", "Switching the plugin off"),
        ("server_removed", "Removing the tool server"),
        (
            "server_change_accepted",
            "Accepting a change to the tool server",
        ),
        ("ability_off", "Switching the ability off"),
        ("ability_reduced", "Keeping fewer choices for the ability"),
        ("plugin_only_read", "Choosing “Only read”"),
        ("ability_changed", "Changing the choices for abilities"),
        ("command_line", "A command (who ran it isn't known)"),
    ] {
        f.db()
            .record_removal_report(
                HistoryPermission {
                    exception: None,
                    row: Some(&deny),
                    module: "Service Connections",
                    module_id: "plexus",
                    all_computers: false,
                },
                PermissionReport {
                    id: pressed,
                    pressed,
                    rows: &[&deny, &allow],
                    more: 2,
                },
                HistoryPerson::default(),
                1001,
            )
            .unwrap();
        let rows = f.rows();
        let entry = &rows.last().unwrap().4;
        assert_eq!(
            entry["summary"],
            "Removed a \"Don't allow\" · Read mail · and 3 more"
        );
        assert_eq!(entry["details"][0]["value"], words);
        assert_eq!(entry["details"][1]["label"], "Don't allow");
        assert_eq!(entry["details"][3]["value"], "and 2 more");
        completeness::assert_complete(entry, 0);
    }
}

#[test]
fn reported_permissions_and_denials_can_be_read_in_english_from_their_words_alone() {
    let f = Scratch::new();
    for (i, pressed) in [
        "plugin_on",
        "plugin_read_and_write",
        "server_added",
        "rule_added",
        "ability_on",
        "ability_widened",
        "ability_changed",
        "command_line",
    ]
    .into_iter()
    .enumerate()
    {
        let mut first = json!({"scope_label":"Send mail", "subject_label":"Mail", "holder":{"kind":"operator"},
            "words":{"scope_label":{"code":"send_mail"},"subject_label":"as_written"}});
        if pressed == "rule_added" {
            first["effect"] = json!("deny");
        }
        let another = json!({"scope_label":"Read notes", "holder":{"kind":"operator"},"words":{"scope_label":"as_written"}});
        let several = pressed == "ability_changed";
        let mut rows = vec![&first];
        if several {
            rows.push(&another);
        }
        f.db()
            .record_given_report(
                HistoryPermission {
                    exception: None,
                    row: Some(&first),
                    module: "Garden Tools",
                    module_id: "garden",
                    all_computers: false,
                },
                PermissionReport {
                    id: pressed,
                    pressed,
                    rows: &rows,
                    more: if several { 2 } else { 0 },
                },
                HistoryPerson::default(),
                1001 + i as i64,
                pressed == "ability_on",
            )
            .unwrap();
        let shown = &f.shown()[0];
        assert_eq!(shown["id"], format!("gv_report_garden:{pressed}"));
        let code = match pressed {
            "command_line" => "by_command".into(),
            pressed => format!("by_{pressed}"),
        };
        assert_eq!(shown["words"]["details"][0]["value"]["code"], code);
        if several {
            assert_eq!(shown["summary"], "Allowed · Send mail · and 3 more");
        }
        completeness::words_english::assert_entry(shown, |module, code, _| {
            (module == "garden" && code == "send_mail").then(|| "Send mail".into())
        });
    }
    assert_eq!(f.shown().len(), 8);
}

#[test]
fn a_command_that_nobody_verified_names_no_person() {
    let f = Scratch::new();
    let row = json!({"scope_label":"Send mail", "holder":{"kind":"agent", "agent_id":"cedar"},
        "words":{"scope_label":"as_written"}});
    let here = HistoryPerson {
        place: Some("this_computer"),
        ..HistoryPerson::default()
    };
    let verified = HistoryPerson {
        verified: true,
        ..here
    };
    let device = HistoryPerson {
        device: Some("0123456789abcdef0123456789abcdef"),
        ..here
    };
    let by_command = ("command", "A command (who ran it isn't known)");
    let by_person = ("person", "Using the command line");
    for (i, (pressed, by, (kind, with))) in [
        ("command_line", here, by_command),
        ("command_line", HistoryPerson::default(), by_command),
        ("command_line", verified, by_person),
        ("command_line", device, by_person),
        (
            "ability_changed",
            here,
            ("person", "Changing the choices for abilities"),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let permission = HistoryPermission {
            exception: None,
            row: Some(&row),
            module: "Garden Tools",
            module_id: "garden",
            all_computers: false,
        };
        let id = format!("press-{i}");
        let rows = [&row];
        let report = || PermissionReport {
            id: &id,
            pressed,
            rows: &rows,
            more: 0,
        };
        let at = 1001 + i as i64;
        f.db()
            .record_removal_report(permission, report(), by, at)
            .unwrap();
        f.db()
            .record_given_report(permission, report(), by, at, false)
            .unwrap();
        for entry in &f.shown()[..2] {
            assert_eq!(entry["answeredBy"]["kind"], kind, "{entry}");
            assert_eq!(entry["details"][0]["value"], with, "{entry}");
            if kind == "command" {
                assert!(entry["answeredBy"].get("verified").is_none(), "{entry}");
                let place = by.place.map_or(Value::Null, Into::into);
                assert_eq!(entry["answeredBy"]["place"], place, "{entry}");
            }
            completeness::words_english::assert_entry(entry, |_, _, _| None);
        }
    }
    // An app that asks for what persons did must not lose these entries.
    let count = |person| {
        let filter = HistoryFilter {
            by_person: Some(person),
            ..HistoryFilter::default()
        };
        f.db().history(filter, None, 100).unwrap().entries.len()
    };
    assert_eq!((count(true), count(false)), (10, 0));
}

/// A name is shown apart from the sentence, but it can still turn the text around.
#[test]
fn hidden_characters_are_replaced_in_every_value_of_a_phrase() {
    let phrase = phrase::Phrase::with(
        "sent_to",
        json!({"places": ["a\u{202e}b"], "computer": {"id": "x", "name": "c\u{202e}d"}}),
    );
    assert_eq!(
        json!(phrase)["v"],
        json!({"places": ["a\u{fffd}b"], "computer": {"id": "x", "name": "c\u{fffd}d"}})
    );
}

#[test]
fn a_large_entry_is_shortened_and_the_answer_is_recorded() {
    let f = Scratch::new();
    let mut large = consent();
    large["facts"] = (0..200)
        .map(|n| json!({"label":format!("Row {n}"),"value":"ü\"".repeat(400)}))
        .collect();
    let card = f.file(large);
    f.answer(&card, "allow_once", 1001).unwrap();
    let request = f.ask("head", "a", |request| {
        let folder = "Ordner ".repeat(100);
        request["paths"] = (0..16).map(|n| format!("/{folder}/{n}")).collect();
    });
    f.db()
        .access_answer(&request, person(None, "deny"), 1002)
        .unwrap();
    for id in [card, request] {
        let entry = f.entry(&id);
        let length = entry.to_string().len();
        assert!((6000..=LONGEST_ENTRY).contains(&length), "{length}");
        assert_eq!(entry["shortened"], true);
        assert!(entry.get("said").is_none());
        assert!(entry["facts"][0]["label"].is_string());
    }
}

#[test]
fn facts_over_the_limit_leave_the_whole_english_entry() {
    let entry = Entry {
        summary: Summary::new("Recorded answer", phrase::Phrase::new("one_permission")),
        prompt: Some("p".repeat(7 * 1024)),
        details: vec![
            Pair::labeled("Setting", "setting", "Changed setting").with_value(
                phrase::Phrase::with("setting", json!({"path":"x".repeat(10 * 1024)})),
            ),
        ],
        ..Entry::default()
    };
    let text = json(&entry);
    let facts = serde_json::to_string(&Said::of(&entry, false).unwrap()).unwrap();
    assert!((7 * 1024..LONGEST_ENTRY).contains(&text.len()));
    assert!(text.len() + facts.len() > LONGEST_WITH_FACTS);
    assert_eq!(fit(entry).unwrap(), text);
}

#[test]
fn stored_facts_do_not_reach_an_app() {
    let f = Scratch::new();
    let id = f.ask("head", "run", |_| {});
    f.db()
        .access_answer(&id, person(None, "deny"), 1001)
        .unwrap();
    let entry = f.entry(&id);
    assert_eq!(
        entry["said"]["summary"],
        json!({"c":"run_command","v":{"command":"npm test","more":false}})
    );
    let shown = &f.shown()[0];
    assert_eq!(shown["id"], id);
    assert_eq!(shown["summary"], entry["summary"]);
    assert_eq!(shown["facts"], entry["facts"]);
    assert!(shown.get("said").is_none());
}

#[test]
fn a_command_phrase_keeps_the_first_line_and_replaces_hidden_characters() {
    let f = Scratch::new();
    let first = format!("echo a\u{202e}{}", "ü".repeat(410));
    let id = f.ask("head", "long command", |request| {
        request["command"] = json!(format!("{first}\nthen wait"));
    });
    f.db()
        .access_answer(&id, person(None, "deny"), 1001)
        .unwrap();
    let entry = f.entry(&id);
    assert_eq!(
        entry["said"]["summary"],
        json!({"c":"run_command","v":{
            "command":format!("echo a\u{fffd}{}", "ü".repeat(393)),"more":true,
        }})
    );
}

#[test]
fn the_least_important_and_longest_texts_are_cut_first() {
    let facts = |values: &[usize]| -> Vec<Pair> {
        let fact = |length: &usize| Pair {
            label: "x".into(),
            value: "a".repeat(*length),
            ..Pair::default()
        };
        values.iter().map(fact).collect()
    };
    let entry = |refused: &[usize], details: &[usize], fact: &[usize]| Entry {
        refused: facts(refused),
        details: facts(details),
        facts: facts(fact),
        prompt: Some("p".repeat(500)),
        ..Entry::default()
    };
    let lengths = |entry: Entry| -> (Vec<usize>, Vec<usize>, Vec<usize>) {
        let json = fit(entry).unwrap();
        assert!(json.len() <= LONGEST_ENTRY);
        let entry: Value = serde_json::from_str(&json).unwrap();
        let of = |list: &str| match entry[list].as_array() {
            Some(facts) => (facts.iter())
                .map(|fact| fact["value"].as_str().unwrap().len())
                .collect(),
            None => vec![],
        };
        (of("refused"), of("details"), of("facts"))
    };

    let (refused, details, facts_left) = lengths(entry(&[3000, 200], &[3000], &[3000]));
    assert!(refused[0] < 3000 && refused[1] == 200, "{refused:?}");
    assert_eq!((details, facts_left), (vec![3000], vec![3000]));

    let (refused, details, facts_left) = lengths(entry(&[3000], &[6000, 400], &[3000]));
    assert_eq!(refused, [SHORTEST_CUT]);
    assert!(details[0] < 6000 && details[1] == 400, "{details:?}");
    assert_eq!(facts_left, [3000]);

    let (refused, details, _) = lengths(entry(&[300; 60], &[300; 20], &[300; 5]));
    assert!(!refused.is_empty() && refused.len() < 60, "{refused:?}");
    assert_eq!(details.len(), 20);
}

#[test]
fn no_more_lines_are_left_out_than_one_after_the_other() {
    let one_by_one = |mut entry: Entry| loop {
        if entry.refused.pop().is_none()
            && entry.details.pop().is_none()
            && entry.facts.pop().is_none()
        {
            return None;
        }
        let short = json(&entry);
        if short.len() <= LONGEST_ENTRY {
            return Some(short);
        }
    };
    // No value is so long that it would be cut first.
    let lines = |count: usize| -> Vec<Pair> {
        let line = |n: usize| Pair {
            label: format!("Row {n}"),
            value: "ü\"\n".repeat(n * 7 % (SHORTEST_CUT / 4)),
            code: n.is_multiple_of(3),
            ..Pair::default()
        };
        (0..count).map(line).collect()
    };
    const COUNTS: [usize; 4] = [0, 1, 5, 40];
    let (mut shortened, mut impossible) = (0, 0);
    for summary in [0, 5000, LONGEST_ENTRY - 400, LONGEST_ENTRY] {
        for refused in COUNTS {
            for (details, facts) in COUNTS.iter().flat_map(|a| COUNTS.map(|b| (*a, b))) {
                let mut entry = Entry {
                    summary: Summary::new("s".repeat(summary), None),
                    refused: lines(refused),
                    details: lines(details),
                    facts: lines(facts),
                    ..Entry::default()
                };
                if json(&entry).len() <= LONGEST_ENTRY {
                    continue;
                }
                let found = fit(entry.clone());
                entry.shortened = true;
                assert_eq!(found, one_by_one(entry), "{refused} {details} {facts}");
                match found {
                    Some(_) => shortened += 1,
                    None => impossible += 1,
                }
            }
        }
    }
    assert!(
        shortened > 30 && impossible > 30,
        "{shortened} {impossible}"
    );
}

#[test]
fn a_cut_text_never_ends_in_half_an_id() {
    let id = computer(&"5a".repeat(16));
    let mut text = format!("Used by sudo on {id}");
    assert!(cut(&mut text, 40));
    assert_eq!(text, "Used by sudo on …");
    let mut text = "é".repeat(100);
    assert!(cut(&mut text, 20));
    assert_eq!(text, format!("{}…", "é".repeat(8)));

    // An id takes the room of a name.
    let line = format!("{}. For {id}", "a".repeat(94));
    assert_eq!(summary::short(&line), line);
    assert_eq!(
        summary::short(&format!("aa{line}")),
        format!("{}. For…", "a".repeat(96))
    );
    assert_eq!(
        summary::short(&"b".repeat(121)),
        format!("{}…", "b".repeat(119))
    );
    assert_eq!(summary::short(&"b".repeat(120)), "b".repeat(120));
}

/// Counts warnings.
struct Warnings(Mutex<Vec<String>>);

impl tracing::Subscriber for Warnings {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() == tracing::Level::WARN
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct Text(String);
        impl tracing::field::Visit for Text {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0.push_str(&format!("{field}={value:?} "));
            }
        }
        let mut text = Text(String::new());
        event.record(&mut text);
        self.0.lock().unwrap().push(text.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[test]
fn an_answer_that_cannot_be_described_still_counts() {
    let f = Scratch::new();
    let odd = f.file(sample(
        "secret-use-approval-v1/filer-request.json",
        "/params",
    ));
    f.sql(
        "UPDATE elicitation_records SET record_json=json_set(record_json, \
         '$.request.secret_use.items[0].statement_b64url','unreadable')",
    );
    let long = f.file(consent());
    let warnings = Arc::new(Warnings(Mutex::new(vec![])));
    tracing::subscriber::with_default(warnings.clone(), || {
        f.answer(&odd, "decline", 1001).unwrap();
        f.db()
            .answer_from_device(&long, "deny", Some(&"d".repeat(20_000)), 1002)
            .unwrap();
    });
    assert_eq!(
        f.entry(&odd),
        json!({
            "v": 1,
            "kind": "secret_use",
            "summary": "Secret use approval",
            "choice": {"id":"decline","label":"Decline","effect":"decline"},
            "answered_by": {"kind":"person","surface":"operator_app"},
        })
    );
    let rows = f.rows();
    assert_eq!(
        (rows[0].1, rows[0].2.as_deref()),
        (1001, Some("agent-cedar"))
    );
    let entry = f.entry(&long);
    assert_eq!(entry["shortened"], true);
    assert_eq!(
        entry["answered_by"]["device"],
        format!("{}…", "d".repeat(LONGEST_BARE_TEXT - 3))
    );
    let warnings = warnings.0.lock().unwrap();
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert!(warnings[0].contains(&odd) && !warnings[0].contains("unreadable"));
}
