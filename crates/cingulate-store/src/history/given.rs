//! Permissions given and denials lifted without a card.
use cingulate_decode::{SignedGrant, SignedLift};
use cingulate_grant::{render_deny, Decision, DenyHolder, DenyPayload, Name, Names, SubjectKind};
use rusqlite::Connection;
use std::collections::BTreeMap;

use super::{
    about, agent, details, insert, known, removal::own_id, sentence, summary, write, Choice, Entry,
    HistoryPerson, Pair, Row,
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
        summary: "Gave permission".into(),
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
            .filter(|subject| subject.kind != SubjectKind::Secret)
            .filter_map(|subject| Some((subject.id.clone(), subject_name(&subject.id)?.into())))
            .collect::<BTreeMap<_, _>>();
        for payload in &payloads {
            about::holders(payload, &mut ids);
        }
        let mut lines = Vec::new();
        let refs: Vec<_> = payloads.iter().collect();
        details::permissions(&refs, Some(&names), None, &mut lines);
        let text = summary::permissions(payloads, Some(&names), false);
        Entry {
            summary: summary::short(&text),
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
    let bare = Entry {
        v: 1,
        kind: "denial_lifted".into(),
        summary: if count == 1 {
            "Took back a \"Don't allow\" on all computers".into()
        } else {
            format!("Took back {count} \"Don't allow\" rules on all computers")
        },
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
    for lift in lifts {
        for target in &lift.record.lifts {
            let Some(denial) = denial(&lift.record.issuer, &target.deny_digest) else {
                continue;
            };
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
                    .map(|row| Pair {
                        label: "No longer counts".into(),
                        value: sentence(&row.line),
                        code: false,
                    }),
            );
        }
    }
    let mut full = bare.clone();
    // Without a known sentence, after a restart for example, the count is all there is.
    if let Some(first) = details.first() {
        let mut text = format!("Took back: \"{}\"", first.value);
        if count > 1 {
            text.push_str(&format!(" and {} more", count - 1));
        }
        full.summary = summary::short(&text);
        full.details = details;
    }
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
