//! The Fonsos a card is for, when they didn't ask themselves. A module such as the
//! vault files a card on its own, and its subject then names only the module.
use cingulate_grant::{GrantPayload, Holder};
use cingulate_statements::Body;
use rusqlite::{params, Connection};

use super::{details::statement, known};
use crate::{ElicitationRecord, Result};

/// Their ids in the card's order, each once and without the card's own subject.
/// A part of the card that this version can't read is left out.
pub(super) fn of_card(record: &ElicitationRecord) -> Vec<String> {
    let request = &record.request;
    let subject = &record.subject;
    let mut ids: Vec<String> = Vec::new();
    // Every permission on the card counts, also one that wasn't taken: the person
    // decided about all of them.
    if let Some(Ok(payloads)) = request.grant.as_ref().map(|grant| grant.payloads()) {
        payloads
            .iter()
            .for_each(|payload| holders(payload, &mut ids));
    }
    for grant in request.option_grants().unwrap_or_default() {
        if let Ok(payload) = grant.body.payload() {
            holders(&payload, &mut ids);
        }
    }
    if let Ok(Some(flow)) = request.retained_flow_install_secrets() {
        for grant in &flow.grants {
            if let Ok(payload) = grant.body.payload() {
                holders(&payload, &mut ids);
            }
        }
    }
    let author = request
        .flow_install
        .as_ref()
        .and_then(|flow| flow.get("author")?.get("agent_id")?.as_str());
    ids.extend(author.map(str::to_owned));
    for item in request.secret_use.iter().flat_map(|body| &body.items) {
        if let Ok(statement) = statement(&item.statement_b64url) {
            ids.extend(match statement.body() {
                Body::AgentSecret(body) => body.agent_id.clone(),
                Body::LocalProgram(body) => body.agent_id.clone(),
                _ => None,
            });
        }
    }
    ids.extend((request.manifest_binding.iter()).map(|body| body.agent_id.clone()));
    ids.extend((request.asked_by.iter()).map(|asked_by| asked_by.agent_id.clone()));
    // `scope` is the module's own note. On a card that the module filed for itself it
    // says whose spending the card is about. On any other card the route has said
    // who asks.
    let of_module = subject.agent_id.is_none()
        && subject.head_agent_id.is_empty()
        && subject.federated.is_none()
        && !record.quick_session;
    if let Some(scope) = request.scope.as_ref().filter(|_| of_module) {
        ids.extend(scope["agent_id"].as_str().map(str::to_owned));
    }

    let mut about = Vec::new();
    for id in ids.iter().filter_map(|id| known(id)) {
        let asked = Some(&id) == subject.agent_id.as_deref().and_then(known).as_ref()
            || Some(&id) == known(&subject.head_agent_id).as_ref();
        if !asked && !about.contains(&id) {
            about.push(id);
        }
    }
    about
}

pub(super) fn holders(payload: &GrantPayload, ids: &mut Vec<String>) {
    for row in payload.rows() {
        if let Holder::Agent { agent_id, .. } = row.holder() {
            ids.push(agent_id.clone());
        }
    }
}

/// Write the Fonsos of the entry `seq`: the one it is filed under, and the others.
pub(super) fn insert(
    conn: &Connection,
    seq: i64,
    answered_at_ms: i64,
    by_person: bool,
    asked: Option<&str>,
    about: &[String],
) -> Result<()> {
    let mut insert = conn.prepare_cached(
        "INSERT OR IGNORE INTO answer_history_agents(agent_id,answered_at_ms,seq,by_person,place) \
         VALUES (?1,?2,?3,?4,?5)",
    )?;
    if let Some(asked) = asked {
        insert.execute(params![asked, answered_at_ms, seq, by_person, None::<i64>])?;
    }
    for (place, agent_id) in (0_i64..).zip(about) {
        insert.execute(params![agent_id, answered_at_ms, seq, by_person, place])?;
    }
    Ok(())
}

/// The Fonsos that the entry `seq` is about, in the card's order.
pub(super) fn of_entry(conn: &Connection, seq: i64) -> Result<Vec<String>> {
    let mut query = conn.prepare_cached(
        "SELECT agent_id FROM answer_history_agents WHERE seq=?1 AND place>=0 ORDER BY place",
    )?;
    let ids = query.query_map([seq], |row| row.get(0))?;
    Ok(ids.collect::<rusqlite::Result<_>>()?)
}
