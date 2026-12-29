use rusqlite::{params, Connection};
use serde::Serialize;
use serde_json::Value;

use crate::{
    app_features, card_requester_name, ids, load, ConsentStore, ElicitationRecord, Result,
    ScopeIdentity, State, OPERATOR_DECISION, QUICK_SESSION,
};

// Declaration order pins the stored JSON bytes independently of map ordering.
#[derive(Serialize)]
struct PersonNotice<'a> {
    elicitation_id: &'a str,
    purpose: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    round: Option<u64>,
    // Absent when the card was filed without a daemon-stamped session scope,
    // such as an install card core files itself. Core then pushes the card
    // with no agent label.
    #[serde(skip_serializing_if = "Option::is_none")]
    asker: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    head: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fields: Option<PersonFields<'a>>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum PersonFields<'a> {
    Escalated {
        card_kind: &'a str,
        subject: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        expires_at_ms: Option<i64>,
        // Always written: a reader takes a missing marker for an older Cingulate, which
        // sent some kinds to the phone only. True means that a person can't allow this
        // card in the app on this computer, so the phone rings at once.
        phone_only: bool,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        via_worker: bool,
        #[serde(skip_serializing_if = "<[String]>::is_empty")]
        replaces: &'a [String],
        #[serde(skip_serializing_if = "Option::is_none")]
        devices: Option<&'a [String]>,
        #[serde(skip_serializing_if = "Option::is_none")]
        local_desktop: Option<bool>,
    },
    Settled {
        outcome: &'a str,
    },
}

impl ElicitationRecord {
    /// Who asks, in the words that core puts into the push. A card without an agent
    /// can carry the caller's bare id or `OPERATOR_DECISION` as its label, and apps
    /// show the module's name for it. A notice has only this one text, so the name
    /// has to stand here.
    fn notice_subject(&self) -> String {
        let label = self.subject.label.as_str();
        let after = |start: &str| {
            label
                .strip_prefix(start)
                .filter(|rest| rest.is_empty() || rest.starts_with(" in project "))
        };
        let requester = card_requester_name(&self.requester, &self.request.kind);
        let (name, rest) = if self.subject.agent_id.is_some() {
            (None, "")
        } else if let Some(rest) = after(OPERATOR_DECISION) {
            (requester, rest)
        } else if let Some(rest) = after(&self.requester) {
            let quick = self.quick_session.then_some(QUICK_SESSION);
            (quick.or(requester), rest)
        } else {
            (None, "")
        };
        name.map_or_else(|| label.to_owned(), |name| format!("{name}{rest}"))
    }

    fn person_notice<'a>(
        &'a self,
        purpose: &'a str,
        asker: Option<&ScopeIdentity>,
        phone_only: bool,
    ) -> Option<PersonNotice<'a>> {
        let transfer = self.request.vault_recovery_transfer.as_ref();
        // Only the initial notification has device routing. The eligible apps learn
        // about closure from their filtered watch, not a general push.
        if transfer.is_some() && purpose != "escalated" {
            return None;
        }
        let card_kind = match self.request.kind.as_str() {
            kind @ ("secret_use" | "sandbox_escape" | "config_plan" | "flow_install") => kind,
            // Core pushes these notices to the phone and has a wording of its own
            // for the kinds above. Every other card goes out as a general one: a
            // kind without a notice would wait without anybody knowing.
            _ => "consent",
        };
        let fields = match purpose {
            "escalated" => {
                let label = if transfer.is_some() {
                    "Credential Vault".to_owned()
                } else {
                    self.notice_subject()
                };
                let mut subject: String = label.chars().take(200).collect();
                if label.chars().count() > 200 {
                    subject.pop();
                    subject.push('…');
                }
                Some(PersonFields::Escalated {
                    card_kind,
                    subject,
                    expires_at_ms: self.expires_at_ms,
                    phone_only,
                    via_worker: self.subject.via_worker,
                    // The phone stays silent when it rang for one of these a
                    // short time ago. A card that asks again after an approval
                    // that didn't count is news, so it names none.
                    replaces: if self.notice_round == 0 {
                        &self.replaces
                    } else {
                        &[]
                    },
                    devices: transfer.map(|transfer| transfer.eligible_devices.as_slice()),
                    local_desktop: transfer.map(|transfer| transfer.local_desktop),
                })
            }
            "settled" => Some(PersonFields::Settled {
                outcome: match self.state {
                    State::Answered => "answered",
                    State::Expired => "expired",
                    _ => return None,
                },
            }),
            "withdrawn" => None,
            _ => return None,
        };
        Some(PersonNotice {
            elicitation_id: &self.elicitation_id,
            purpose,
            round: (self.notice_round > 0).then_some(self.notice_round),
            asker: asker.map(ScopeIdentity::target),
            head: self.head.as_ref().map(|head| head.target()),
            fields,
        })
    }
}

pub(crate) fn enqueue_person_notice(
    conn: &Connection,
    record: &ElicitationRecord,
    purpose: &str,
) -> Result<()> {
    if let Some(body) = person_notice_body(conn, record, purpose)? {
        insert_person_notice(
            conn,
            &record.elicitation_id,
            purpose,
            record.notice_round,
            &body,
        )?;
    }
    Ok(())
}

/// Bring the notice about an open card up to date while it still waits to be
/// sent: it carries the card's deadline and name, and a refresh changes both.
pub(crate) fn refresh_person_notice(conn: &Connection, record: &ElicitationRecord) -> Result<()> {
    if let Some(body) = person_notice_body(conn, record, "escalated")? {
        conn.execute(
            "UPDATE access_notices SET body_json=?3 WHERE elicitation_id=?1 \
             AND purpose='escalated' AND round=?2 AND status='pending'",
            params![record.elicitation_id, record.notice_round, body],
        )?;
    }
    Ok(())
}

fn person_notice_body(
    conn: &Connection,
    record: &ElicitationRecord,
    purpose: &str,
) -> Result<Option<String>> {
    // Older records predate the stored asker field. Their owner still contains
    // the daemon's scope coordinates; a bare requester-supplied session is not
    // sufficient to address a notice. A card with no attested scope at all still
    // queues its notices, with `asker` omitted, so the person's phone is told.
    let asker = match &record.asker {
        Some(asker) => Some(asker.clone()),
        None => {
            let owner: String = conn.query_row(
                "SELECT owner FROM elicitation_records WHERE elicitation_id=?1",
                [&record.elicitation_id],
                |row| row.get(0),
            )?;
            serde_json::from_str::<(Value, String)>(&owner)
                .ok()
                .and_then(|(_, session)| {
                    serde_json::from_str::<(Value, String, u64)>(&session).ok()
                })
                .map(|(_, scope_ref, scope_epoch)| ScopeIdentity {
                    scope_ref,
                    scope_epoch,
                    agent_id: None,
                })
        }
    };
    record
        .person_notice(purpose, asker.as_ref(), phone_only(conn, record)?)
        .map(|body| serde_json::to_string(&body).map_err(crate::Error::from))
        .transpose()
}

/// Whether only a phone can allow this card, by what the app on this computer named
/// when it last read the cards.
fn phone_only(conn: &Connection, record: &ElicitationRecord) -> Result<bool> {
    if let Some(transfer) = &record.request.vault_recovery_transfer {
        return Ok(!transfer.local_desktop);
    }
    match record.request.features_to_allow() {
        Ok(None) => Ok(false),
        Ok(Some(needed)) => Ok(!app_features::desktop_knows(conn, &needed)?),
        // Nobody can allow what can't be read, but the person should still hear of it.
        Err(_) => Ok(true),
    }
}

fn insert_person_notice(
    conn: &Connection,
    id: &str,
    purpose: &str,
    round: u64,
    body: &str,
) -> Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO access_notices(elicitation_id,purpose,body_json,round) VALUES (?1,?2,?3,?4)",
        params![id, purpose, body, round],
    )?;
    Ok(())
}

impl ConsentStore {
    pub(crate) fn backfill_person_notices(&self) -> Result<()> {
        // An already-backfilled store must not open a backfill write transaction.
        let missing = self.read(|conn| {
            let mut missing = Vec::new();
            for id in ids(conn, "SELECT elicitation_id FROM elicitation_records AS records WHERE state='pending' AND NOT EXISTS (SELECT 1 FROM access_notices AS notices WHERE notices.elicitation_id=records.elicitation_id AND notices.purpose='escalated' AND notices.round=COALESCE(json_extract(records.record_json,'$.noticeRound'),0)) ORDER BY elicitation_id", [])? {
                if let Some(record) = load(conn, &id)? {
                    if let Some(body) = person_notice_body(conn, &record, "escalated")? {
                        missing.push((id, record.notice_round, body));
                    }
                }
            }
            Ok(missing)
        })?;
        if missing.is_empty() {
            return Ok(());
        }
        self.transaction(|tx| {
            for (id, round, body) in missing {
                insert_person_notice(tx, &id, "escalated", round, &body)?;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::ScratchDir;
    use crate::{RequestIdentity, StorageBackend, Subject};
    use cingulate_decode::ConsentRequest;
    use std::time::Duration;

    fn identity() -> RequestIdentity {
        RequestIdentity {
            quick_session: false,
            owner: "attested-owner".into(),
            requester: "reserved:cerebellum".into(),
            subject: Subject {
                agent_id: None,
                head_agent_id: String::new(),
                label: "ALF".into(),
                via_worker: false,
                worker_title: None,
                federated: None,
            },
            resolved_name: None,
            asker: Some(ScopeIdentity {
                scope_ref: "sc_asker".into(),
                scope_epoch: 3,
                agent_id: None,
            }),
            head: None,
            project_id: None,
        }
    }

    fn assert_escalated_body(request: Value, fields: &str) {
        assert_escalated_body_for(identity(), request, fields);
    }

    fn assert_escalated_body_for(identity: RequestIdentity, request: Value, fields: &str) {
        let scratch = ScratchDir::new("cingulate-phone-notice");
        let descriptor = crate::storage_descriptor(None, scratch.path().to_str().unwrap());
        let store = ConsentStore::open(&descriptor, 100).unwrap().0;
        let record = store
            .create(&identity, ConsentRequest::decode(request).unwrap(), 100)
            .unwrap()
            .record;
        let expected = format!(
            r#"{{"elicitation_id":"{}","purpose":"escalated","asker":{{"scope_epoch":3,"scope_ref":"sc_asker"}},"fields":{fields}}}"#,
            record.elicitation_id
        );
        let notices = store.access_notices(100).unwrap();
        assert_eq!(notices.len(), 1);
        assert_eq!(
            store.access_notice_body(&notices[0]).unwrap().unwrap(),
            expected
        );

        // Upgraded stores recreate missing notices through the same builder.
        store
            .transaction(|tx| {
                tx.execute("DELETE FROM access_notices", [])?;
                Ok(())
            })
            .unwrap();
        store.backfill_person_notices().unwrap();
        let notices = store.access_notices(100).unwrap();
        assert_eq!(notices.len(), 1);
        assert_eq!(
            store.access_notice_body(&notices[0]).unwrap().unwrap(),
            expected
        );

        let asker = identity.asker;
        let withdrawn = (record.person_notice("withdrawn", asker.as_ref(), false)).unwrap();
        assert_eq!(
            serde_json::to_string(&withdrawn).unwrap(),
            format!(
                r#"{{"elicitation_id":"{}","purpose":"withdrawn","asker":{{"scope_epoch":3,"scope_ref":"sc_asker"}}}}"#,
                record.elicitation_id
            )
        );
        let mut settled = record;
        settled.state = State::Answered;
        let body = (settled.person_notice("settled", asker.as_ref(), false)).unwrap();
        assert_eq!(
            serde_json::to_string(&body).unwrap(),
            format!(
                r#"{{"elicitation_id":"{}","purpose":"settled","asker":{{"scope_epoch":3,"scope_ref":"sc_asker"}},"fields":{{"outcome":"answered"}}}}"#,
                settled.elicitation_id
            )
        );
    }

    fn flow_install_request() -> Value {
        let vector: Value = serde_json::from_str(include_str!(
            "../../../test-vectors/flow-install-secrets-v2/filing.json"
        ))
        .unwrap();
        vector["params"].clone()
    }

    #[test]
    fn escalated_phone_delivery_secret_use() {
        let vector: Value = serde_json::from_str(include_str!(
            "../../../test-vectors/secret-use-approval-v2/filer-request.json"
        ))
        .unwrap();
        assert_escalated_body(
            vector["params"].clone(),
            r#"{"card_kind":"secret_use","subject":"ALF","expires_at_ms":1700000600000,"phone_only":true}"#,
        );
    }

    #[test]
    fn escalated_phone_delivery_config_plan() {
        assert_escalated_body(
            serde_json::json!({"kind":"config_plan","expires_in_ms":300000,"binding":{"correlation":"fake-correlation"},"config_plan":{
                "plan_digest":"fake-plan-digest","base_revision":"42",
                "apply":{"operation":"change","rollback_to":null,"modules":[],"review":null},"changes":[{
                    "module_id":"example-module","project_id":"example-project","path":"settings.enabled",
                    "old":false,"new":true,"old_source":"default","new_source":"project","apply":"live"
                }],"other_sections":{}
            }}),
            r#"{"card_kind":"config_plan","subject":"ALF","expires_at_ms":300100,"phone_only":true}"#,
        );
    }

    #[test]
    fn escalated_phone_delivery_flow_install_with_secrets() {
        assert_escalated_body(
            flow_install_request(),
            r#"{"card_kind":"flow_install","subject":"ALF","expires_at_ms":1700000600000,"phone_only":true}"#,
        );
    }

    #[test]
    fn escalated_phone_delivery_consent_has_false_flag() {
        assert_escalated_body(
            serde_json::from_str(include_str!(
                "../../../test-vectors/elicitation-request-v1/valid/app-grant-once.json"
            ))
            .unwrap(),
            r#"{"card_kind":"consent","subject":"ALF","expires_at_ms":60100,"phone_only":false}"#,
        );
    }

    #[test]
    fn escalated_worker_consent_includes_via_worker() {
        let mut identity = identity();
        identity.subject.via_worker = true;
        assert_escalated_body_for(
            identity,
            serde_json::from_str(include_str!(
                "../../../test-vectors/elicitation-request-v1/valid/app-grant-once.json"
            ))
            .unwrap(),
            r#"{"card_kind":"consent","subject":"ALF","expires_at_ms":60100,"phone_only":false,"via_worker":true}"#,
        );
    }

    #[test]
    fn escalated_worker_sandbox_escape_includes_via_worker() {
        let mut identity = identity();
        identity.subject.via_worker = true;
        assert_escalated_body_for(
            identity,
            serde_json::json!({"kind":"sandbox_escape", "sandbox_escape":{
                "call_key":"example", "command":"printf example", "cwd":"/example",
                "shell":"/bin/sh", "escapes_level":"standard", "background":true,
                "reason":"Show the example.", "expires_in_ms":600000
            }}),
            r#"{"card_kind":"sandbox_escape","subject":"ALF","expires_at_ms":600100,"phone_only":true,"via_worker":true}"#,
        );
    }

    #[test]
    fn escalated_phone_delivery_flow_install_without_secrets_has_false_flag() {
        let mut request = flow_install_request();
        let flow = request["flow_install"].as_object_mut().unwrap();
        flow.remove("secrets");
        flow.remove("flow_identity");
        assert_escalated_body(
            request,
            r#"{"card_kind":"flow_install","subject":"ALF","phone_only":false}"#,
        );
    }

    /// A filing of `kind` and a time at which it can be filed.
    fn filing(kind: &str) -> (Value, i64) {
        fn sample(text: &str, pointer: &str) -> Value {
            let file: Value = serde_json::from_str(text).unwrap();
            file.pointer(pointer).unwrap().clone()
        }
        match kind {
            "consent" => (
                sample(
                    include_str!(
                        "../../../test-vectors/elicitation-request-v1/valid/app-grant-once.json"
                    ),
                    "",
                ),
                100,
            ),
            "package" => (
                sample(
                    include_str!("../../../test-vectors/consent-package-card-v1/request.json"),
                    "/params",
                ),
                100,
            ),
            "flow_decision" => (
                sample(
                    include_str!("../../../test-vectors/consent-requester-v1/reenable-body.json"),
                    "",
                ),
                100,
            ),
            "flow_install" => (flow_install_request(), 100),
            "secret_use" => (
                sample(
                    include_str!(
                        "../../../test-vectors/secret-use-approval-v2/filer-request.json"
                    ),
                    "/params",
                ),
                100,
            ),
            "sandbox_escape" => (
                serde_json::json!({"kind":kind, "sandbox_escape":{
                    "call_key":"example", "command":"printf example", "cwd":"/example",
                    "shell":"/bin/sh", "escapes_level":"standard", "background":true,
                    "reason":"Show the example.", "expires_in_ms":600000
                }}),
                100,
            ),
            "config_plan" => (
                serde_json::json!({"kind":kind, "expires_in_ms":300000, "binding":{}, "config_plan":{
                    "plan_digest":"example", "base_revision":"42",
                    "apply":{"operation":"change","rollback_to":null,"modules":[],"review":null},
                    "changes":[{
                        "module_id":"example", "path":"settings.enabled", "old":false, "new":true,
                        "old_source":"default", "new_source":"user", "apply":"live"
                    }]
                }}),
                100,
            ),
            "vault_access" => (
                sample(
                    include_str!("../../../test-vectors/vault-access-cards-served-v1/enroll-zero-grants-filing-request.json"),
                    "/params",
                ),
                4_000_000_000_000,
            ),
            "vault_recovery_passkey" => (
                sample(
                    include_str!("../../../test-vectors/vault-recovery-passkey-served-v1.1/recovery-passkey-filing-request.json"),
                    "/params",
                ),
                1_800_000_000_000,
            ),
            "vault_recovery_transfer" => crate::recovery_transfer::sample_filing(),
            "grant" => (
                sample(
                    include_str!("../../../test-vectors/bot-grants-served-v1/named-cards.json"),
                    "/cases/0/file/params",
                ),
                1_794_355_300_123,
            ),
            other => panic!("no sample filing for the kind {other}"),
        }
    }

    #[test]
    fn a_card_that_can_be_allowed_on_this_computer_is_announced_there_first() {
        for kind in [
            "sandbox_escape",
            "config_plan",
            "secret_use",
            "vault_recovery_passkey",
        ] {
            let (request, now) = filing(kind);
            let request = ConsentRequest::decode(request).unwrap();
            let needed = request.features_to_allow().unwrap().unwrap();
            assert!(!needed.is_empty(), "{kind}");
            let phone_only = |app: Option<crate::AppFeatures>| {
                let scratch = ScratchDir::new("cingulate-notice-where");
                let descriptor = crate::storage_descriptor(None, scratch.path().to_str().unwrap());
                let store = ConsentStore::open(&descriptor, now).unwrap().0;
                if let Some(app) = app {
                    store.keep_app_features(&app, now).unwrap();
                }
                store.create(&identity(), request.clone(), now).unwrap();
                let notices = store.access_notices(now).unwrap();
                let raw = store.access_notice_body(&notices[0]).unwrap().unwrap();
                serde_json::from_str::<Value>(&raw).unwrap()["fields"]["phone_only"].clone()
            };
            let desktop = |features: &[&'static str]| {
                let features = features.iter().copied();
                crate::AppFeatures::new(crate::AppKind::Desktop, None, features)
            };
            assert_eq!(phone_only(None), true, "{kind}");
            assert_eq!(phone_only(Some(desktop(&needed))), false, "{kind}");
            for missing in &needed {
                let rest: Vec<_> = needed
                    .iter()
                    .copied()
                    .filter(|one| one != missing)
                    .collect();
                assert_eq!(phone_only(Some(desktop(&rest))), true, "{kind}: {missing}");
            }
            // The app on another computer says nothing about this one.
            let elsewhere = crate::AppFeatures::new(
                crate::AppKind::OtherComputer,
                Some("22222222222222222222222222222222"),
                needed.iter().copied(),
            );
            assert_eq!(phone_only(Some(elsewhere)), true, "{kind}");
        }
    }

    #[test]
    fn a_card_of_every_kind_tells_the_person_and_takes_it_back() {
        for kind in cingulate_decode::CARD_KINDS {
            let (request, now) = filing(kind);
            let scratch = ScratchDir::new("cingulate-every-kind-notice");
            let descriptor = crate::storage_descriptor(None, scratch.path().to_str().unwrap());
            let store = ConsentStore::open(&descriptor, now).unwrap().0;
            let request = ConsentRequest::decode(request).unwrap();
            assert_eq!(request.kind, kind);
            // No app has read the cards on this computer yet.
            let phone_only = request.features_to_allow().unwrap().is_some();
            let private = request.vault_recovery_transfer.is_some();
            let mut identity = identity();
            if private {
                identity.requester = crate::principal::VAULT.into();
                identity.owner = serde_json::json!([crate::principal::VAULT, ""]).to_string();
            }
            let id = store
                .create(&identity, request, now)
                .unwrap()
                .record
                .elicitation_id;

            let check = |stage: &str| {
                let notices = store.access_notices(now).unwrap();
                let [notice] = notices.as_slice() else {
                    panic!("{kind}, {stage}: {} notices", notices.len());
                };
                assert_eq!(notice.purpose, "escalated", "{kind}, {stage}");
                let raw = store.access_notice_body(notice).unwrap().unwrap();
                let fields = &serde_json::from_str::<Value>(&raw).unwrap()["fields"];
                let card_kind = match kind {
                    "secret_use" | "sandbox_escape" | "config_plan" | "flow_install" => kind,
                    _ => "consent",
                };
                assert_eq!(fields["card_kind"], card_kind, "{kind}, {stage}");
                assert_eq!(fields["phone_only"], phone_only, "{kind}, {stage}");
                assert_eq!(
                    fields["subject"],
                    if private { "Credential Vault" } else { "ALF" },
                    "{kind}, {stage}"
                );
                if private {
                    assert_eq!(fields["devices"], serde_json::json!([]));
                    assert_eq!(fields["local_desktop"], true);
                }
            };
            check("filed");
            // A store of a version that queued none gets it at the next start.
            store
                .transaction(|tx| {
                    tx.execute("DELETE FROM access_notices", [])?;
                    Ok(())
                })
                .unwrap();
            store.backfill_person_notices().unwrap();
            check("after a start");

            store.withdraw(&identity.owner, &id, now).unwrap();
            let purposes: Vec<_> = store
                .access_notices(now)
                .unwrap()
                .into_iter()
                .map(|notice| notice.purpose)
                .collect();
            assert_eq!(
                purposes,
                if private { &[][..] } else { &["withdrawn"][..] },
                "{kind}"
            );
        }
    }

    #[test]
    fn recovery_transfer_migration_keeps_all_previous_card_kinds_and_allows_older_writes() {
        use crate::{can_use_newer, history, open_sqlite, MIGRATIONS, MIGRATION_NAMESPACE};
        use rusqlite::functions::FunctionFlags;

        let current_dir = ScratchDir::new("cingulate-migration-transfer-source");
        let current = crate::storage_descriptor(None, current_dir.path().to_str().unwrap());
        let source = ConsentStore::open(&current, 0).unwrap().0;
        let old_dir = ScratchDir::new("cingulate-migration-transfer-old");
        let descriptor = crate::storage_descriptor(None, old_dir.path().to_str().unwrap());
        let old = open_sqlite(&descriptor).unwrap();
        old.with_conn(|conn| {
            conn.create_scalar_function(
                "cingulate_migration14_normalize_audit",
                1,
                FunctionFlags::SQLITE_UTF8,
                |context| context.get::<String>(0),
            )?;
            history::register_migration(conn)
        })
        .unwrap();
        old.migrate(MIGRATION_NAMESPACE, &MIGRATIONS[..45]).unwrap();
        let mut original = Vec::new();
        for kind in cingulate_decode::CARD_KINDS
            .into_iter()
            .filter(|kind| *kind != "vault_recovery_transfer")
        {
            let (params, now) = filing(kind);
            let request = ConsentRequest::decode(params).unwrap();
            let record = source.create(&identity(), request, now).unwrap().record;
            old.with_conn(|conn| {
                conn.execute("INSERT INTO elicitation_records(elicitation_id,owner,record_json,state,expires_at_ms,vault_access,vault_recovery_passkey,secret_use,sandbox_escape,config_plan,grant_card)
                    VALUES (?1,?2,?3,'pending',?4,?5,?6,?7,?8,?9,?10)", params![
                        record.elicitation_id, identity().owner, serde_json::to_string(&record).unwrap(), record.expires_at_ms,
                        kind == "vault_access", kind == "vault_recovery_passkey", record.request.is_secret_card(),
                        kind == "sandbox_escape", kind == "config_plan", kind == "grant",
                    ])?;
                Ok(())
            }).unwrap();
            original.push(record);
        }
        drop(old);
        let store = ConsentStore::open(&descriptor, 0).unwrap().0;
        assert_eq!(store.open_cards().unwrap().len(), original.len());
        for old in &original {
            assert_eq!(
                store
                    .get_phone(&old.elicitation_id, 0)
                    .unwrap()
                    .unwrap()
                    .request,
                old.request
            );
        }
        store.read(|conn| {
            assert!(can_use_newer(conn, 45));
            let changed: i64 = conn.query_row("SELECT count(*) FROM cingulate_changes WHERE vault_recovery_transfer<>0", [], |row| row.get(0))?;
            assert_eq!(changed, 0);
            // A writer of the preceding schema leaves both new marks false.
            conn.execute("UPDATE elicitation_records SET record_json=record_json || ' ' WHERE elicitation_id=?1", [&original[0].elicitation_id])?;
            let mark: bool = conn.query_row("SELECT vault_recovery_transfer FROM cingulate_changes ORDER BY version DESC LIMIT 1", [], |row| row.get(0))?;
            assert!(!mark);
            Ok(())
        }).unwrap();
    }

    #[test]
    fn fully_backfilled_cards_need_no_write_transaction() {
        let scratch = ScratchDir::new("cingulate-backfill");
        let descriptor = crate::storage_descriptor(None, scratch.path().to_str().unwrap());
        let store = ConsentStore::open(&descriptor, 100).unwrap().0;
        let identity = identity();
        let request = ConsentRequest::decode(
            serde_json::from_str(include_str!(
                "../../../test-vectors/elicitation-request-v1/valid/app-grant-once.json"
            ))
            .unwrap(),
        )
        .unwrap();
        store.create(&identity, request, 100).unwrap();
        store
            .read(|conn| {
                conn.busy_timeout(Duration::ZERO)?;
                Ok(())
            })
            .unwrap();
        let StorageBackend::Sqlite { path } = &descriptor.backend else {
            unreachable!()
        };
        let writer = Connection::open(path).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        let writes = store.write_count();
        assert_eq!(store.access_notices(100).unwrap().len(), 1);
        // A second connection owns the write lock, but a no-op backfill needs only reads.
        store.backfill_person_notices().unwrap();
        assert_eq!(store.write_count(), writes);
        writer.execute_batch("ROLLBACK").unwrap();
    }
}
