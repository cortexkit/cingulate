use cingulate_decode::config_answer_bytes;
use sha2::{Digest, Sha256};

use crate::*;

#[derive(Debug, Clone, Copy)]
pub enum ConfigPlanAnswerRoute<'a> {
    Paired(&'a str),
    LocalDesktop,
}

impl ConfigPlanAnswerRoute<'_> {
    fn statement_kind(self) -> &'static str {
        match self {
            Self::Paired(_) => "ck-config-consent/v3",
            Self::LocalDesktop => "ck-config-consent-local/v1",
        }
    }

    pub fn statement_kind_refusal(self) -> Refusal {
        let route = match self {
            Self::Paired(_) => "the paired route",
            Self::LocalDesktop => "the local Desktop route",
        };
        Refusal::new(
            "elicitation_config_plan_required",
            format!(
                "config_plan statement on {route} must have v = {}",
                self.statement_kind()
            ),
        )
    }
}

#[derive(Deserialize)]
struct StatementKind {
    v: String,
}

#[derive(Debug, Clone, Copy)]
pub struct ConfigPlanAnswer<'a> {
    pub choice: &'a str,
    pub route: Option<ConfigPlanAnswerRoute<'a>>,
    pub statement: Option<&'a str>,
    pub signature: Option<&'a str>,
    pub expected_round: u64,
}

impl ConsentStore {
    pub fn answer_config_plan(
        &self,
        id: &str,
        answer: ConfigPlanAnswer<'_>,
        now_ms: i64,
    ) -> Result<Mutation<AnswerOutcome>> {
        self.answer_config_plan_with_presence(id, answer, PersonCheck::NotAsked, now_ms)
    }

    /// `check` comes from the serving module, not the answer body.
    pub fn answer_config_plan_with_presence(
        &self,
        id: &str,
        answer: ConfigPlanAnswer<'_>,
        check: PersonCheck,
        now_ms: i64,
    ) -> Result<Mutation<AnswerOutcome>> {
        self.transaction(|tx| {
            let Some(record) = load_retained(tx, id, now_ms)? else {
                return Ok(Mutation {
                    value: AnswerOutcome::NotFound,
                    settlements: vec![],
                });
            };
            self.record_config_plan_answer(tx, id, record, answer, check, now_ms)
        })
    }

    // Roundless store callers have no request params and can only submit an
    // unsigned decline, never approval. Binding that decline to a reviewed
    // round protects nothing, so read its current round in the recording
    // transaction. The answer handler supplies its explicit expectedRound.
    pub(super) fn answer_unsigned_config_plan(
        &self,
        id: &str,
        choice: &str,
        device: Option<&str>,
        now_ms: i64,
    ) -> Result<Mutation<AnswerOutcome>> {
        self.transaction(|tx| {
            let Some(record) = load_retained(tx, id, now_ms)? else {
                return Ok(Mutation {
                    value: AnswerOutcome::NotFound,
                    settlements: vec![],
                });
            };
            let answer = ConfigPlanAnswer {
                choice,
                route: device.map(ConfigPlanAnswerRoute::Paired),
                statement: None,
                signature: None,
                expected_round: record.notice_round,
            };
            self.record_config_plan_answer(tx, id, record, answer, PersonCheck::NotAsked, now_ms)
        })
    }

    fn record_config_plan_answer(
        &self,
        tx: &Transaction<'_>,
        id: &str,
        mut record: ElicitationRecord,
        answer: ConfigPlanAnswer<'_>,
        check: PersonCheck,
        now_ms: i64,
    ) -> Result<Mutation<AnswerOutcome>> {
        let ConfigPlanAnswer {
            choice,
            route,
            statement,
            signature,
            expected_round,
        } = answer;
        if record.request.kind != "config_plan" {
            return Err(refuse(
                "elicitation_invalid_request",
                "statement requires config_plan",
            ));
        }
        let route = route.ok_or_else(|| {
            refuse(
                "elicitation_requester_refused",
                "config_plan requires a paired device or the verified local Desktop",
            )
        })?;
        let bytes = statement
            .map(|s| {
                let bytes = config_answer_bytes(s, 4096, "statement")
                    .map_err(|_| Error::Refused(route.statement_kind_refusal()))?;
                // Read only the top-level version. The requester verifies the
                // original bytes and signature, including every other claim.
                if bytes.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{')
                    || !serde_json::from_slice::<StatementKind>(&bytes)
                        .is_ok_and(|kind| kind.v == route.statement_kind())
                {
                    return Err(Error::Refused(route.statement_kind_refusal()));
                }
                Ok(bytes)
            })
            .transpose()?;
        if expected_round != record.notice_round {
            return Ok(Mutation {
                value: AnswerOutcome::RoundChanged {
                    current_round: record.notice_round,
                },
                settlements: vec![],
            });
        }
        // An answer that was recorded in time stays what it is. Sent again after a
        // lost reply, it has to come back as recorded: "expired" would say that
        // nothing was allowed.
        if matches!(record.state, State::Pending | State::Expired)
            && record.expires_at_ms.is_some_and(|at| at <= now_ms)
        {
            return Err(refuse("elicitation_expired", "config_plan has expired"));
        }
        if !matches!(choice, "approve" | "decline") {
            return Err(refuse(
                "elicitation_invalid_choice",
                "choice must name an option",
            ));
        }
        if choice == "approve" && (statement.is_none() || signature.is_none()) {
            return Err(refuse(
                "elicitation_invalid_request",
                "config_plan approve requires statement and signature_b64url",
            ));
        }
        if let Some(signature) = signature {
            config_answer_bytes(signature, 1024, "signature_b64url").map_err(Error::Refused)?;
        }
        let same = record.state == State::Answered
            && record.answered_choice_id.as_deref() == Some(choice)
            && record.statement.as_deref() == statement
            && record.signature_b64url.as_deref() == signature;
        if same {
            return Ok(Mutation {
                value: AnswerOutcome::AlreadyAnswered(record),
                settlements: vec![],
            });
        }
        // Not before the retry: an older version may have recorded such an answer.
        if choice == "approve" {
            let plan = record.request.config_plan.as_ref();
            if let Some(reason) = plan.and_then(|plan| plan.decline_only()) {
                return Err(refuse("elicitation_invalid_choice", reason));
            }
        }
        let digest = bytes
            .as_ref()
            .map(|bytes| format!("{:x}", Sha256::digest(bytes)));
        if let Some(digest) = &digest {
            let reused: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM config_plan_audit WHERE elicitation_id=?1 AND statement_sha256=?2)", params![id, digest], |row| row.get(0))?;
            if reused {
                return Ok(Mutation {
                    value: AnswerOutcome::StatementReused,
                    settlements: vec![],
                });
            }
        }
        if record.state != State::Pending {
            return Ok(Mutation {
                value: AnswerOutcome::Conflict(record),
                settlements: vec![],
            });
        }
        let requires_presence = choice == "approve" && record.requires_presence();
        if choice == "approve" && !check.allows(requires_presence) {
            return Ok(Mutation {
                value: AnswerOutcome::CardRefused {
                    record,
                    refusal: CardAnswerRefusal::PresenceRequired,
                },
                settlements: vec![],
            });
        }
        let seq = record.answer_seq.unwrap_or(0) + 1;
        tx.execute("INSERT INTO config_plan_audit(elicitation_id,answer_seq,choice,answered_at_ms,statement_sha256,statement_length) VALUES (?1,?2,?3,?4,?5,?6)",
                params![id, seq, choice, now_ms, digest, bytes.as_ref().map(|b| b.len() as i64)])?;
        record.answer_seq = Some(seq);
        record.statement = statement.map(str::to_owned);
        record.signature_b64url = signature.map(str::to_owned);
        record.unverified = None;
        (record.answered_device, record.answered_surface) = match route {
            ConfigPlanAnswerRoute::Paired(device) => (Some(device.to_owned()), None),
            ConfigPlanAnswerRoute::LocalDesktop => (None, Some("operator_app".to_owned())),
        };
        record.presence = requires_presence.then(|| "verified".to_owned());
        self.commit_answer(tx, &mut record, choice, now_ms, None)?;
        Ok(Mutation {
            value: AnswerOutcome::Answered(record.clone()),
            settlements: vec![record],
        })
    }

    /// Reopening and removal of the old current-answer feed row share one
    /// transaction, so readers cannot observe a pending card with a stale answer.
    /// If another card is open under the same key, the answered one is withdrawn
    /// instead and the returned record says so.
    pub fn report_unverified(
        &self,
        owner: &str,
        id: &str,
        seq: u64,
        code: &str,
        now_ms: i64,
    ) -> Result<ElicitationRecord> {
        self.transaction(|tx| {
            let mut record = owned(tx, owner, id, now_ms)?;
            if record.request.kind != "config_plan" || record.requester != "reserved:callosum" {
                return Err(refuse("elicitation_requester_refused", "report_unverified requires callosum config_plan"));
            }
            if !matches!(code, "time" | "plan" | "decision" | "signature" | "key") {
                return Err(refuse("elicitation_invalid_request", "code must be time|plan|decision|signature|key"));
            }
            if record.expires_at_ms.is_some_and(|at| at <= now_ms) {
                return Err(refuse("elicitation_expired", "config_plan has expired"));
            }
            if record.answer_seq != Some(seq) || seq == 0 {
                return Err(refuse("elicitation_invalid_request", "answer_seq is stale or does not name the latest answer"));
            }
            if record.state != State::Answered {
                return Err(refuse("elicitation_invalid_request", "report_unverified requires an answered card"));
            }
            tx.execute("UPDATE config_plan_audit SET unverified_code=?3,reported_at_ms=?4 WHERE elicitation_id=?1 AND answer_seq=?2", params![id,seq,code,now_ms])?;
            tx.execute("DELETE FROM elicitation_answers WHERE elicitation_id=?1", [id])?;
            history::forget(tx, id)?;
            tx.execute("UPDATE elicitation_records SET acknowledged=0,notice_delivered=0,settled_at_ms=NULL WHERE elicitation_id=?1", [id])?;
            let unverified = json!({"code":code,"reported_at_ms":now_ms});
            record.answered_choice_id = None;
            record.answered_at_ms = None;
            record.answered_uptime_ms = None;
            record.answered_device = None;
            record.answered_surface = None;
            record.presence = None;
            record.statement = None;
            record.signature_b64url = None;
            record.unverified = Some(unverified.clone());
            // The plan can have been filed again since the answer. A key has one
            // open card, so that one asks the person now, and this one closes.
            if let Some(mut open) = open_card(tx, owner, record.request.dedup_key.as_deref())? {
                if open.request.config_plan == record.request.config_plan {
                    open.unverified = Some(unverified);
                    save(tx, &open)?;
                }
                terminal(tx, &mut record, State::Withdrawn, None, now_ms, now_ms)?;
                return Ok(record);
            }
            record.notice_round += 1;
            record.state = State::Pending;
            // The setting can have changed since the answer.
            record.follow_everyday_check(self.everyday_check());
            save(tx, &record)?;
            enqueue_person_notice(tx, &record, "escalated")?;
            tx.execute("UPDATE access_notices SET closed_at_ms=NULL WHERE elicitation_id=?1", [id])?;
            Ok(record)
        })
    }
}

fn open_card(
    tx: &Transaction<'_>,
    owner: &str,
    dedup_key: Option<&str>,
) -> Result<Option<ElicitationRecord>> {
    let id: Option<String> = tx
        .query_row(
            "SELECT elicitation_id FROM elicitation_records \
             WHERE owner=?1 AND dedup_key=?2 AND state='pending'",
            params![owner, dedup_key],
            |row| row.get(0),
        )
        .optional()?;
    id.map_or(Ok(None), |id| load(tx, &id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::ScratchDir;

    // Unpadded base64url for {"v":"ck-config-consent/v3"}.
    const PAIRED_STATEMENT: &str = "eyJ2IjoiY2stY29uZmlnLWNvbnNlbnQvdjMifQ";

    struct Scratch {
        store: Option<ConsentStore>,
        root: ScratchDir,
    }
    impl Scratch {
        fn new() -> Self {
            Self {
                root: ScratchDir::new("cingulate-config-plan"),
                store: None,
            }
        }
        fn descriptor(&self) -> StorageDescriptor {
            storage_descriptor(None, self.root.path().to_str().unwrap())
        }
        fn open(&mut self) {
            let descriptor = self.descriptor();
            let opened = ConsentStore::open_with_number_floor(&descriptor, 100, Arc::new(|| 0));
            self.store = Some(opened.unwrap().0);
        }
        fn db(&self) -> &ConsentStore {
            self.store.as_ref().unwrap()
        }
        fn file(&self) -> String {
            self.file_keyed(None, |_| {})
        }
        fn approve(&self, id: &str, now: i64) {
            let answer = ConfigPlanAnswer {
                choice: "approve",
                route: Some(ConfigPlanAnswerRoute::Paired("fake-phone")),
                statement: Some(PAIRED_STATEMENT),
                signature: Some("AQ"),
                expected_round: 0,
            };
            let reply = self.db().answer_config_plan(id, answer, now).unwrap();
            assert!(matches!(reply.value, AnswerOutcome::Answered(_)));
        }
        fn file_keyed(&self, key: Option<&str>, change: impl FnOnce(&mut Value)) -> String {
            let mut sample: Value = serde_json::from_str(include_str!(
                "../../../test-vectors/config-plan-v1/filing.json"
            ))
            .unwrap();
            sample["params"]["config_plan"]["apply"] =
                json!({"operation":"change","rollback_to":null,"modules":[],"review":null});
            let plan = sample["params"]["config_plan"].as_object_mut().unwrap();
            plan.remove("other_sections");
            if let Some(key) = key {
                sample["params"]["dedup_key"] = json!(key);
            }
            change(&mut sample["params"]);
            self.db()
                .create(
                    &RequestIdentity {
                        quick_session: false,
                        owner: "callosum-owner".into(),
                        requester: "reserved:callosum".into(),
                        subject: Subject {
                            agent_id: None,
                            head_agent_id: String::new(),
                            label: "CortexKit settings".into(),
                            via_worker: false,
                            worker_title: None,
                            federated: None,
                        },
                        resolved_name: None,
                        asker: None,
                        head: None,
                        project_id: None,
                    },
                    ConsentRequest::decode(sample["params"].clone()).unwrap(),
                    100,
                )
                .unwrap()
                .record
                .elicitation_id
        }
    }
    #[test]
    fn config_plan_store_refuses_wrong_kind_and_missing_answer_route() {
        let mut f = Scratch::new();
        f.open();
        let id = f.file();
        assert_eq!(
            f.db()
                .answer_config_plan(
                    &id,
                    ConfigPlanAnswer {
                        choice: "approve",
                        route: None,
                        statement: Some("AA"),
                        signature: Some("AQ"),
                        expected_round: 0
                    },
                    101
                )
                .unwrap_err()
                .code(),
            "elicitation_requester_refused"
        );
        f.db()
            .transaction(|tx| {
                let mut r = load(tx, &id)?.unwrap();
                r.request.kind = "consent".into();
                save(tx, &r)
            })
            .unwrap();
        assert_eq!(
            f.db()
                .answer_config_plan(
                    &id,
                    ConfigPlanAnswer {
                        choice: "approve",
                        route: Some(ConfigPlanAnswerRoute::Paired("fake-phone")),
                        statement: Some("AA"),
                        signature: Some("AQ"),
                        expected_round: 0
                    },
                    101
                )
                .unwrap_err()
                .code(),
            "elicitation_invalid_request"
        );
        assert_eq!(
            f.db()
                .report_unverified("callosum-owner", &id, 0, "key", 101)
                .unwrap_err()
                .code(),
            "elicitation_requester_refused"
        );
    }

    /// Up to 0.95.0 a card said "This computer's settings", which is wrong on every other
    /// device. One that waits across the update takes the new texts when it's filed again.
    #[test]
    fn a_waiting_card_of_an_older_version_stays_and_takes_the_new_texts() {
        let mut f = Scratch::new();
        f.open();
        let id = f.file_keyed(Some("plan"), |_| {});
        let new = f.db().get(&id, 100).unwrap().unwrap();
        f.db()
            .transaction(|tx| {
                let mut old = load(tx, &id)?.unwrap();
                old.request.prompt = "Review this computer's settings changes.".into();
                old.request.target.label = "This computer's settings".into();
                old.subject.label = "This computer's settings".into();
                save(tx, &old)
            })
            .unwrap();
        assert_eq!(f.file_keyed(Some("plan"), |_| {}), id);
        let card = f.db().get(&id, 100).unwrap().unwrap();
        assert_eq!(card.request.prompt, new.request.prompt);
        assert_eq!(card.request.target, new.request.target);
        assert_eq!(card.subject, new.subject);
        assert!(card.replaces.is_empty());
    }

    /// The texts aren't signed. New words for the same plan must not close the card
    /// that somebody is reading, whichever list was there before.
    #[test]
    fn the_same_plan_with_other_texts_stays_the_same_card() {
        let mut f = Scratch::new();
        f.open();
        let lists = |title: Option<&str>, direction: Option<&str>| {
            f.file_keyed(Some("plan"), |params| {
                let change = params["config_plan"]["changes"][0].clone();
                let row = |more: Value| {
                    let mut row = json!({"module_id":change["module_id"],
                        "project_id":change["project_id"],"path":change["path"]});
                    row.as_object_mut()
                        .unwrap()
                        .extend(more.as_object().unwrap().clone());
                    json!([row])
                };
                if let Some(title) = title {
                    params["field_texts"] = row(json!({"module_name":"Example Tools",
                        "title":title,"from":"Off","to":"On"}));
                }
                if let Some(direction) = direction {
                    params["field_directions"] = row(json!({"direction":direction}));
                }
            })
        };
        let id = lists(None, None);
        for (title, direction) in [
            (Some("Search"), None),
            (Some("Find"), Some("loosens")),
            (Some("Find"), Some("tightens")),
            (None, Some("tightens")),
            (None, None),
        ] {
            assert_eq!(lists(title, direction), id, "{title:?} {direction:?}");
            let card = f.db().get_phone(&id, 100).unwrap().unwrap().phone(None);
            let shown =
                |list: &str, member: &str| card[list][0][member].as_str().map(str::to_owned);
            assert_eq!(shown("fieldTexts", "title").as_deref(), title);
            assert_eq!(shown("fieldDirections", "direction").as_deref(), direction);
            assert_eq!(card.get("replaces"), None);
        }

        // Another plan is another question.
        let other = f.file_keyed(Some("plan"), |params| {
            params["config_plan"]["base_revision"] = json!("43");
        });
        assert_ne!(other, id);
    }

    #[test]
    fn unverified_answer_gives_way_to_the_card_filed_since() {
        for same_plan in [true, false] {
            let mut f = Scratch::new();
            f.open();
            let first = f.file_keyed(Some("plan"), |_| {});
            f.approve(&first, 101);
            let second = f.file_keyed(Some("plan"), |params| {
                if !same_plan {
                    params["config_plan"]["base_revision"] = json!("43");
                }
            });
            assert_ne!(first, second);

            let closed = f
                .db()
                .report_unverified("callosum-owner", &first, 1, "signature", 102)
                .unwrap();
            assert_eq!(closed.state, State::Withdrawn);
            assert_eq!(closed.answered_choice_id, None);
            let unverified = json!({"code":"signature","reported_at_ms":102});
            assert_eq!(closed.unverified.as_ref(), Some(&unverified));
            let audited: String = f
                .db()
                .read(|conn| {
                    Ok(conn.query_row(
                        "SELECT unverified_code FROM config_plan_audit WHERE elicitation_id=?1",
                        [&first],
                        |row| row.get(0),
                    )?)
                })
                .unwrap();
            assert_eq!(audited, "signature");

            // Only a card with the same plan can say that its approval failed.
            let open = f.db().get_phone(&second, 102).unwrap().unwrap();
            assert_eq!(open.state, State::Pending);
            assert_eq!(open.unverified, same_plan.then_some(unverified));
            f.approve(&second, 103);
            let answered = f.db().get_phone(&second, 103).unwrap().unwrap();
            assert_eq!(answered.unverified, None);
        }
    }

    #[test]
    fn config_plan_notice_rounds_order_retries_and_isolate_stale_results() {
        let mut f = Scratch::new();
        f.open();
        let id = f.file();
        f.db()
            .answer_config_plan(
                &id,
                ConfigPlanAnswer {
                    choice: "approve",
                    route: Some(ConfigPlanAnswerRoute::Paired("fake-phone")),
                    statement: Some(PAIRED_STATEMENT),
                    signature: Some("AQ"),
                    expected_round: 0,
                },
                101,
            )
            .unwrap();
        let settled = f.db().access_notices(102).unwrap().pop().unwrap();
        let body = f.db().access_notice_body(&settled).unwrap().unwrap();
        assert_eq!((settled.purpose.as_str(), settled.round), ("settled", 0));
        f.db()
            .report_unverified("callosum-owner", &id, 1, "signature", 102)
            .unwrap();
        assert_eq!(f.db().access_notices(102).unwrap().len(), 1);
        f.db()
            .access_notice_result(&settled, &body, "transport", 102)
            .unwrap();
        assert!(f.db().access_notices(102).unwrap().is_empty());
        f.db()
            .access_notice_result(&settled, &body, "ok", 1000)
            .unwrap();
        let escalated = f.db().access_notices(1000).unwrap().pop().unwrap();
        assert_eq!(
            (escalated.purpose.as_str(), escalated.round),
            ("escalated", 1)
        );
        let next = f.db().access_notice_body(&escalated).unwrap().unwrap();
        assert_eq!(serde_json::from_str::<Value>(&next).unwrap()["round"], 1);
        // Asking again rings again, so the module that rings hears the same round.
        let waiting = f.db().waiting_cards(&[id.as_str()], 1001).unwrap();
        assert_eq!((waiting.len(), waiting[0].round), (1, 1));
        assert!(serde_json::from_str::<Value>(&body)
            .unwrap()
            .get("round")
            .is_none());
        f.db()
            .answer_config_plan(
                &id,
                ConfigPlanAnswer {
                    choice: "decline",
                    route: Some(ConfigPlanAnswerRoute::Paired("fake-phone")),
                    statement: None,
                    signature: None,
                    expected_round: 1,
                },
                1001,
            )
            .unwrap();
        let second = f.db().access_notices(1001).unwrap().pop().unwrap();
        assert_eq!((second.purpose.as_str(), second.round), ("settled", 1));
        f.db()
            .access_notice_result(&settled, &body, "ok", 1002)
            .unwrap();
        assert!(f.db().access_notice_body(&second).unwrap().is_some());
        assert!(f.db().access_notice_body(&settled).unwrap().is_none());
        drop(f.store.take());
        f.open();
        let record = f.db().get_owned("callosum-owner", &id, 1002).unwrap();
        assert_eq!(record.notice_round, 1);
        assert_eq!(record.answer_seq, Some(2));
        assert_eq!(f.db().access_notices(1002).unwrap()[0].round, 1);
    }

    #[test]
    fn config_plan_reopened_unsigned_decline_from_device() {
        assert_reopened_unsigned_decline(|store, id, choice| {
            store.answer_from_device(id, choice, Some("fake-phone"), 103)
        });
    }

    #[test]
    fn card_settled_reopened_card_has_distinct_ids_and_ack_is_per_settlement() {
        let mut f = Scratch::new();
        f.open();
        let id = f.file();
        f.db()
            .answer_from_device(&id, "decline", Some("fake-phone"), 101)
            .unwrap();
        let first = f.db().card_settled_pending(64).unwrap().remove(0);
        f.db()
            .report_unverified("callosum-owner", &id, 1, "signature", 102)
            .unwrap();
        f.db()
            .answer_from_device(&id, "decline", Some("fake-phone"), 103)
            .unwrap();
        let rows = f.db().card_settled_pending(64).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].seq, 1);
        assert_eq!(rows[1].seq, 2);
        assert_eq!(rows[0].msg_id(), format!("{id}:prefrontal:1"));
        assert_eq!(rows[1].msg_id(), format!("{id}:prefrontal:2"));
        f.db().card_settled_published(&first).unwrap();
        assert_eq!(
            f.db().card_settled_pending(64).unwrap(),
            vec![rows[1].clone()]
        );
        f.db().card_settled_published(&first).unwrap();
        assert_eq!(f.db().card_settled_counts().unwrap()[4].published, 1);
        // Publishing prior settlements must not suppress a later reopened settlement.
        f.db().card_settled_published(&rows[1]).unwrap();
        f.db()
            .report_unverified("callosum-owner", &id, 2, "signature", 104)
            .unwrap();
        f.db()
            .answer_from_device(&id, "decline", Some("fake-phone"), 105)
            .unwrap();
        let third = f.db().card_settled_pending(64).unwrap();
        assert_eq!(third.len(), 1);
        assert_eq!(third[0].seq, 3);
        assert_eq!(third[0].msg_id(), format!("{id}:prefrontal:3"));
    }

    #[test]
    fn a_card_names_the_cards_it_took_the_place_of() {
        let mut f = Scratch::new();
        f.open();
        let file = |revision: usize| {
            f.file_keyed(Some("plan"), |params| {
                params["config_plan"]["base_revision"] = json!(revision.to_string());
            })
        };
        let shown = |id: &str| f.db().get_phone(id, 100).unwrap().unwrap().phone(None);
        let notice = |id: &str| -> Value {
            let round = f.db().get_phone(id, 100).unwrap().unwrap().notice_round;
            let body: String = f
                .db()
                .read(|conn| {
                    Ok(conn.query_row(
                        "SELECT body_json FROM access_notices WHERE elicitation_id=?1 \
                         AND purpose='escalated' AND round=?2",
                        params![id, round],
                        |row| row.get(0),
                    )?)
                })
                .unwrap();
            serde_json::from_str(&body).unwrap()
        };
        let mut ids = vec![file(0)];
        assert_eq!(shown(&ids[0]).get("replaces"), None);
        assert_eq!(notice(&ids[0])["fields"].get("replaces"), None);
        // The same plan again is the same card, not a replacement.
        assert_eq!(file(0), ids[0]);
        assert_eq!(shown(&ids[0]).get("replaces"), None);

        for revision in 1..=20 {
            let id = file(revision);
            let before: Vec<_> = ids.iter().rev().take(MAX_REPLACED).cloned().collect();
            assert_eq!(shown(&id)["replaces"], json!(before));
            assert_eq!(notice(&id)["fields"]["replaces"], json!(before));
            ids.push(id);
        }

        // An approval that couldn't be verified has to ring, also shortly after.
        let last = ids.last().unwrap();
        let requester = f.db().get_owned("callosum-owner", last, 100).unwrap();
        assert_eq!(requester.requester_read_wire(None).get("replaces"), None);
        f.approve(last, 101);
        f.db()
            .report_unverified("callosum-owner", last, 1, "signature", 102)
            .unwrap();
        assert_eq!(notice(last)["round"], 1);
        assert_eq!(notice(last)["fields"].get("replaces"), None);
    }

    /// A settings change can wait while the person is away for days. Nothing but
    /// an answer or a withdrawal may end its card, also after a restart, and an
    /// answer that can't be verified has to put the question back.
    #[test]
    fn a_card_without_a_deadline_waits_and_can_be_asked_again() {
        const DAY: i64 = crate::RETENTION_MS;
        let mut f = Scratch::new();
        f.open();
        let id = f.file_keyed(Some("plan"), |params| {
            params.as_object_mut().unwrap().remove("expires_in_ms");
        });
        f.db().sweep(100 + 40 * DAY).unwrap();
        f.store = None;
        f.open();
        let waiting = f.db().get_phone(&id, 100 + 40 * DAY).unwrap().unwrap();
        assert_eq!(waiting.state, State::Pending);
        assert_eq!(waiting.expires_at_ms, None);

        let answered = 100 + 41 * DAY;
        f.approve(&id, answered);
        f.store = None;
        f.open();
        f.db().sweep(answered + DAY - 1).unwrap();
        let read = |at| f.db().get_owned("callosum-owner", &id, at);
        let record = read(answered + DAY - 1).unwrap();
        assert_eq!(record.statement.as_deref(), Some(PAIRED_STATEMENT));
        assert_eq!(record.signature_b64url.as_deref(), Some("AQ"));

        let again = f
            .db()
            .report_unverified("callosum-owner", &id, 1, "time", answered + DAY - 1)
            .unwrap();
        assert_eq!(again.state, State::Pending);
        assert_eq!((again.notice_round, again.expires_at_ms), (1, None));
        f.db().sweep(answered + 40 * DAY).unwrap();
        assert_eq!(
            read(answered + 40 * DAY).unwrap().state,
            State::Pending,
            "a reopened card waits as long as the first time"
        );
    }

    #[test]
    fn a_plan_with_content_that_no_app_knows_is_not_approved() {
        let mut f = Scratch::new();
        f.open();
        let id = f.file_keyed(None, |params| {
            params["config_plan"]["other_sections"] = json!({"future":{"example":true}});
        });
        let answer = |choice, signed: bool| {
            let answer = ConfigPlanAnswer {
                choice,
                route: Some(ConfigPlanAnswerRoute::Paired("fake-phone")),
                statement: signed.then_some(PAIRED_STATEMENT),
                signature: signed.then_some("AQ"),
                expected_round: 0,
            };
            f.db().answer_config_plan(&id, answer, 101)
        };
        let refused = answer("approve", true).unwrap_err();
        assert_eq!(refused.code(), "elicitation_invalid_choice");
        assert!(matches!(
            answer("decline", false).unwrap().value,
            AnswerOutcome::Answered(_)
        ));
    }

    #[test]
    fn a_check_that_did_not_hold_approves_nothing() {
        let mut f = Scratch::new();
        f.open();
        let id = f.file();
        let approve = |check| {
            let answer = ConfigPlanAnswer {
                choice: "approve",
                route: Some(ConfigPlanAnswerRoute::Paired("fake-phone")),
                statement: Some(PAIRED_STATEMENT),
                signature: Some("AQ"),
                expected_round: 0,
            };
            f.db()
                .answer_config_plan_with_presence(&id, answer, check, 101)
                .unwrap()
                .value
        };
        assert!(matches!(
            approve(PersonCheck::Failed),
            AnswerOutcome::CardRefused {
                refusal: CardAnswerRefusal::PresenceRequired,
                ..
            }
        ));
        assert!(matches!(
            approve(PersonCheck::NotAsked),
            AnswerOutcome::Answered(_)
        ));
    }

    #[test]
    fn a_recorded_answer_sent_again_after_the_deadline_is_not_expired() {
        let answer = |choice, signature| ConfigPlanAnswer {
            choice,
            route: Some(ConfigPlanAnswerRoute::Paired("fake-phone")),
            statement: (choice == "approve").then_some(PAIRED_STATEMENT),
            signature,
            expected_round: 0,
        };
        let mut f = Scratch::new();
        f.open();
        let id = f.file();
        let deadline = f
            .db()
            .get_phone(&id, 100)
            .unwrap()
            .unwrap()
            .expires_at_ms
            .unwrap();
        let send = |choice, signature, at| {
            f.db()
                .answer_config_plan(&id, answer(choice, signature), at)
                .map(|mutation| mutation.value)
        };
        assert!(matches!(
            send("approve", Some("AQ"), deadline - 1).unwrap(),
            AnswerOutcome::Answered(_)
        ));
        f.db().sweep(deadline + 1).unwrap();
        let AnswerOutcome::AlreadyAnswered(record) =
            send("approve", Some("AQ"), deadline + 1).unwrap()
        else {
            panic!("the same answer has to come back as recorded");
        };
        assert_eq!(record.answered_choice_id.as_deref(), Some("approve"));
        assert!(matches!(
            send("approve", Some("Ag"), deadline + 1).unwrap(),
            AnswerOutcome::StatementReused
        ));
        assert!(matches!(
            send("decline", None, deadline + 1).unwrap(),
            AnswerOutcome::Conflict(_)
        ));

        // A card without an answer still ends at its deadline, before the sweep
        // settles it and after.
        let id = f.file();
        for swept in [false, true] {
            if swept {
                f.db().sweep(deadline).unwrap();
            }
            for choice in ["approve", "decline"] {
                let error = f
                    .db()
                    .answer_config_plan(&id, answer(choice, Some("AQ")), deadline)
                    .unwrap_err();
                assert_eq!(error.code(), "elicitation_expired", "{choice} {swept}");
            }
        }
    }

    #[test]
    fn config_plan_reopened_unsigned_decline_through_card_answer() {
        assert_reopened_unsigned_decline(|store, id, choice| {
            let provenance = AnswerProvenance {
                device: Some("fake-phone"),
                surface: None,
            };
            store.answer_with_card_picks(
                id,
                choice,
                provenance,
                None,
                None,
                CardPicksAnswer::default(),
                103,
            )
        });
    }

    fn assert_reopened_unsigned_decline(
        answer: impl Fn(&ConsentStore, &str, &str) -> Result<Mutation<AnswerOutcome>>,
    ) {
        let mut f = Scratch::new();
        f.open();
        let uptime = Arc::new(AtomicU64::new(280));
        let source = uptime.clone();
        f.store
            .as_mut()
            .unwrap()
            .set_uptime_clock(Arc::new(move || {
                std::time::Duration::from_millis(source.load(Ordering::SeqCst))
            }));
        let id = f.file();
        f.db()
            .answer_config_plan(
                &id,
                ConfigPlanAnswer {
                    choice: "approve",
                    route: Some(ConfigPlanAnswerRoute::Paired("fake-phone")),
                    statement: Some(PAIRED_STATEMENT),
                    signature: Some("AQ"),
                    expected_round: 0,
                },
                101,
            )
            .unwrap();
        assert_eq!(
            f.db()
                .get_phone(&id, 101)
                .unwrap()
                .unwrap()
                .answered_uptime_ms,
            Some(280)
        );
        let reopened = f
            .db()
            .report_unverified("callosum-owner", &id, 1, "signature", 102)
            .unwrap();
        assert_eq!(reopened.state, State::Pending);
        assert_eq!(reopened.answered_uptime_ms, None);

        uptime.store(640, Ordering::SeqCst);
        let declined = answer(f.db(), &id, "decline").unwrap();
        let AnswerOutcome::Answered(record) = declined.value else {
            panic!(
                "reopened unsigned decline was not recorded: {:?}",
                declined.value
            );
        };
        assert_eq!(record.state, State::Answered);
        assert_eq!(record.answered_choice_id.as_deref(), Some("decline"));
        assert_eq!(record.answered_uptime_ms, Some(640));
        assert_eq!(record.notice_round, 1);
        assert_eq!(record.answer_seq, Some(2));
        assert!(record.statement.is_none());
        assert!(record.signature_b64url.is_none());
        assert_eq!(declined.settlements.len(), 1);
        assert!(matches!(
            answer(f.db(), &id, "decline").unwrap().value,
            AnswerOutcome::AlreadyAnswered(_)
        ));
        assert_eq!(
            answer(f.db(), &id, "approve").unwrap_err().code(),
            "elicitation_invalid_request"
        );
        assert_eq!(
            f.db().answer(&id, "decline", 103).unwrap_err().code(),
            "elicitation_requester_refused"
        );
        assert_eq!(
            f.db()
                .answer_config_plan(
                    &id,
                    ConfigPlanAnswer {
                        choice: "decline",
                        route: Some(ConfigPlanAnswerRoute::Paired("fake-phone")),
                        statement: None,
                        signature: None,
                        expected_round: 0,
                    },
                    103
                )
                .unwrap()
                .value,
            AnswerOutcome::RoundChanged { current_round: 1 }
        );
        drop(f.store.take());
        f.open();
        let stored = f.db().get_owned("callosum-owner", &id, 103).unwrap();
        assert_eq!(stored.answered_choice_id.as_deref(), Some("decline"));
        assert_eq!(stored.answer_seq, Some(2));
    }

    #[test]
    fn config_plan_round_migration_preserves_outbox_history_and_order() {
        let mut f = Scratch::new();
        let old = open_sqlite(&f.descriptor()).unwrap();
        old.migrate(MIGRATION_NAMESPACE, &MIGRATIONS[..11]).unwrap();
        old.with_conn(|conn| {
            conn.execute("INSERT INTO access_notices(rowid,elicitation_id,purpose,body_json,status,attempts,retry_at_ms,last_error) VALUES (17,'el_fake','settled','{}','delivered',3,123,'transport')",[])?;
            Ok(())
        }).unwrap();
        drop(old);
        f.open();
        f.db().read(|conn| {
            let row:(i64,i64,String,i64,i64,Option<String>,u64)=conn.query_row("SELECT rowid,attempts,status,retry_at_ms,COUNT(*),last_error,round FROM access_notices",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?)))?;
            assert_eq!(row,(17,3,"delivered".into(),123,1,Some("transport".into()),0));
            Ok(())
        }).unwrap();
    }
}
