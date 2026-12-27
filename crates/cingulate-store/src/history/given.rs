//! Permissions given and denials lifted without a card.
use cingulate_decode::{SignedGrant, SignedLift};
use cingulate_grant::{
    deny_words, render_deny, Decision, DenyHolder, DenyPayload, Name, Names, ResourceKind,
};
use rusqlite::Connection;
use serde_json::json;
use std::collections::BTreeMap;

use super::{
    about, agent, details, insert, known,
    phrase::{thing, Phrase, Summary},
    removal::own_id,
    sentence, summary, write, Choice, Entry, HistoryPerson, Pair, Row,
};
use crate::Result;

/// A checked denial from memory, if the service has seen the record before.
pub struct HistoryDenial<'a> {
    pub payload: &'a DenyPayload,
    pub subject_names: &'a BTreeMap<String, String>,
}

pub(crate) fn permissions<'a>(
    conn: &Connection,
    grants: &[&SignedGrant],
    by: HistoryPerson<'_>,
    now_ms: i64,
    subject_name: &impl Fn(&str) -> Option<&'a str>,
) -> Result<()> {
    let payloads = grants
        .iter()
        .map(|grant| grant.payload())
        .collect::<std::result::Result<Vec<_>, _>>()
        .ok();
    let permanent = payloads.as_ref().is_some_and(|payloads| {
        payloads
            .iter()
            .all(|payload| payload.decision() == Decision::Use && payload.expires_at_ms().is_none())
    });
    let bare = Entry {
        v: 1,
        kind: "permission_given".into(),
        summary: Summary::new("Gave permission", Phrase::new("gave_permission")),
        choice: Choice {
            id: "allow".into(),
            effect: Some("grant".into()),
            duration: permanent.then(|| "permanent".into()),
            signed: true,
            ..Choice::default()
        },
        answered_by: person(by),
        ..Entry::default()
    };
    let mut ids = Vec::new();
    let full = payloads.map(|payloads| {
        let names = payloads
            .iter()
            .flat_map(|payload| payload.rows())
            .map(|row| row.subject())
            .filter_map(|subject| Some((subject.id.clone(), subject_name(&subject.id)?.into())))
            .collect::<BTreeMap<_, _>>();
        for payload in &payloads {
            about::holders(payload, &mut ids);
        }
        let mut lines = Vec::new();
        let named: Vec<_> = payloads
            .into_iter()
            .map(|one| (one, Some(&names)))
            .collect();
        details::permissions(&named, None, &mut lines);
        let mut summary = summary::permissions(named, false);
        summary.text = summary::short(&summary.text);
        Entry {
            summary,
            details: lines,
            ..bare.clone()
        }
    });
    record(conn, "given", now_ms, ids, full, bare)
}

pub(crate) fn lifts<'a>(
    conn: &Connection,
    lifts: &[&SignedLift],
    by: HistoryPerson<'_>,
    now_ms: i64,
    subject_name: &impl Fn(&str) -> Option<&'a str>,
    denial: impl Fn(&str, &str) -> Option<HistoryDenial<'a>>,
) -> Result<()> {
    let count: usize = lifts.iter().map(|lift| lift.record.lifts.len()).sum();
    let counts = json!({"count": count});
    let bare = Entry {
        v: 1,
        kind: "denial_lifted".into(),
        summary: Summary::new(
            super::words::ended::lift_english(&counts),
            Phrase::with("history_denials_lifted", counts.clone()),
        ),
        choice: Choice {
            id: "lift".into(),
            effect: Some("lift".into()),
            ..Choice::default()
        },
        answered_by: person(by),
        ..Entry::default()
    };
    let mut ids = Vec::new();
    let mut details = Vec::new();
    let mut known = 0;
    let mut holders = Vec::new();
    let mut subjects = Vec::new();
    for lift in lifts {
        for target in &lift.record.lifts {
            let Some(denial) = denial(&lift.record.issuer, &target.deny_digest) else {
                continue;
            };
            known += 1;
            let mut names = Names::default();
            for row in denial.payload.rows() {
                if let DenyHolder::Agent { agent_id } = row.holder() {
                    ids.push(agent_id.clone());
                    names.agents.insert(agent_id.clone(), name(agent(agent_id)));
                }
                let id = &row.subject().id;
                if let Some(text) = denial
                    .subject_names
                    .get(id)
                    .map(String::as_str)
                    .or_else(|| subject_name(id))
                {
                    names.subjects.insert(id.clone(), name(text.to_owned()));
                }
            }
            details.extend(
                render_deny(denial.payload, &names)
                    .rows
                    .into_iter()
                    .zip(denial.payload.rows())
                    .zip(deny_words(denial.payload, &names))
                    .map(|((row, signed), filed)| {
                        let subject = signed.subject();
                        let resource = signed.resource();
                        let mut values = details::subject_values(
                            subject.kind,
                            &subject.id,
                            &row.subject,
                            resource,
                        );
                        if let Some(resource) = resource {
                            values["place"] = json!(if resource.kind == ResourceKind::Email {
                                "to"
                            } else {
                                "on"
                            });
                        }
                        let holder = json!(match signed.holder() {
                            DenyHolder::Agent { agent_id } => details::fonso_holder(agent_id),
                            DenyHolder::Project { project_root } =>
                                details::project_holder(project_root),
                            DenyHolder::EveryAgent => Phrase::new("every_fonso"),
                        });
                        let mut titled_holder = holder.clone();
                        if titled_holder["c"] == "holder_project" {
                            titled_holder["v"]["project"] = json!(row.holder.name);
                        }
                        holders.push(titled_holder);
                        subjects.push(
                            json!({"kind":subject.kind,"id":subject.id,"name":row.subject.name}),
                        );
                        values["holder"] = holder;
                        if let Some(actions) = signed.actions() {
                            values["what"] = json!(actions
                                .iter()
                                .map(|action| thing(&action.id, Some(&action.label)))
                                .collect::<Vec<_>>());
                        }
                        let mut pair = Pair::labeled(
                            "No longer counts",
                            "no_longer_counts",
                            sentence(&row.line),
                        )
                        .with_value(Phrase::with("denial", values));
                        pair.phrases.filed = filed.map(|phrase| {
                            let mut words = json!(phrase);
                            if let Some(person) = words
                                .get_mut("values")
                                .and_then(|values| values.get_mut("fonso"))
                                .and_then(serde_json::Value::as_object_mut)
                            {
                                person.remove("name");
                            }
                            words
                        });
                        pair
                    }),
            );
        }
    }
    let mut full = bare.clone();
    // Unknown records still count, but cannot establish a common holder or subject.
    let mut values = counts;
    if known == count && !details.is_empty() {
        values["complete"] = json!(true);
        if holders.iter().all(|who| who == &holders[0]) {
            values["holder"] = holders[0].clone();
        }
        if subjects.iter().all(|what| what == &subjects[0]) {
            values["subject"] = subjects[0].clone();
        }
    }
    full.summary = Summary::new(
        summary::short(&super::words::ended::lift_english(&values)),
        Phrase::with("history_denials_lifted", values),
    );
    full.details = details;
    record(conn, "lift", now_ms, ids, Some(full), bare)
}

fn name(name: String) -> Name {
    Name {
        name,
        source: "history".into(),
    }
}

fn person(by: HistoryPerson<'_>) -> super::AnsweredBy {
    HistoryPerson {
        verified: false,
        ..by
    }
    .answered_by()
}

fn record(
    conn: &Connection,
    prefix: &str,
    now_ms: i64,
    ids: Vec<String>,
    full: Option<Entry>,
    bare: Entry,
) -> Result<()> {
    let id = own_id(conn, prefix, now_ms)?;
    let row = Row {
        answered_at_ms: now_ms,
        agent_id: None,
        by_person: true,
        entry_json: write(&id, full, bare),
        about: ids.iter().filter_map(|id| known(id)).collect(),
    };
    insert(conn, &id, Some(row))
}
