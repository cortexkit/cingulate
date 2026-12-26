//! The signed permissions of an ordinary card: behind an option, and behind what
//! the person ticked in a section.
//!
//! A signature makes the difference between a permission that counts on all of the
//! person's computers and the choice for this computer that the same answer was
//! before. The rows of the outbox say which of the two an answer was.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_decode::{option_signed_things, ConsentRequest, OptionGrant};
use cingulate_grant::{render, Names};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

use crate::{refuse, ElicitationRecord, Error, GrantApproval, OptionGrantContainer, Result, State};

/// What an answer signs, in signing order; empty for an answer without signatures.
pub(super) fn signed(
    record: &ElicitationRecord,
    choice: &str,
    selections: Option<&Value>,
    approval: GrantApproval<'_>,
) -> Result<Vec<OptionGrantContainer>> {
    let GrantApproval::Options(signatures) = approval else {
        return Ok(Vec::new());
    };
    let taken = record
        .request
        .taken_option_grants(choice, selections)
        .map_err(Error::Refused)?;
    let containers = signatures
        .containers(&option_signed_things(&taken))
        .map_err(Error::Refused)?;
    Ok(taken
        .into_iter()
        .zip(containers)
        .map(|(grant, (grant_id, container))| OptionGrantContainer {
            grant_id,
            section: grant.section,
            container,
        })
        .collect())
}

/// The containers of an answered card, in signing order. `None` if the answer
/// carried no signature.
pub(super) fn load(
    conn: &Connection,
    record: &ElicitationRecord,
) -> Result<Option<Vec<OptionGrantContainer>>> {
    let (State::Answered, Some(choice)) = (record.state, &record.answered_choice_id) else {
        return Ok(None);
    };
    let mut containers = Vec::new();
    let taken = record
        .request
        .taken_option_grants(choice, record.selections.as_ref())
        .map_err(Error::Refused)?;
    let count = taken.len();
    for grant in taken {
        let container = conn
            .query_row(
                "SELECT container FROM grant_card_outbox WHERE elicitation_id=?1 AND grant_id=?2",
                params![record.elicitation_id, grant.grant_id],
                |row| row.get(0),
            )
            .optional()?;
        containers.extend(container.map(|container| OptionGrantContainer {
            grant_id: grant.grant_id,
            section: grant.section,
            container,
        }));
    }
    // An answer signs all of them or none. If only some are left, the others were
    // lost, and the requester must not take the rest for the whole answer.
    if !containers.is_empty() && containers.len() < count {
        return Err(rusqlite::Error::QueryReturnedNoRows.into());
    }
    Ok((!containers.is_empty()).then_some(containers))
}

/// Refuse to sign a permission that ended while its card was open. The same
/// answer without a signature is still possible: how long it counts on this
/// computer is up to the filer.
pub(super) fn refuse_ended(
    record: &ElicitationRecord,
    choice: &str,
    selections: Option<&Value>,
    now_ms: i64,
) -> Result<()> {
    let taken = record
        .request
        .taken_option_grants(choice, selections)
        .map_err(Error::Refused)?;
    match ended(&taken, now_ms)? {
        Some(_) => Err(refuse(
            "elicitation_expired",
            "this choice's permission has ended; the card stays open for its other choices",
        )),
        None => Ok(()),
    }
}

pub(super) fn ended(grants: &[OptionGrant], now_ms: i64) -> Result<Option<&OptionGrant>> {
    for grant in grants {
        if grant.body.ended(now_ms).map_err(Error::Refused)? {
            return Ok(Some(grant));
        }
    }
    Ok(None)
}

/// The most bytes that signing adds to what one reader gets: the rendered
/// permissions for an app, or the containers for the requester.
pub(super) fn served_bytes(request: &ConsentRequest) -> Result<usize> {
    // Signature, signer, member names and the digests of a signed list.
    const AROUND: usize = 4 * 1024;
    let (mut rendered, mut containers) = (0, 0);
    for grant in request.option_grants().map_err(Error::Refused)? {
        let payload = grant.body.payload().map_err(Error::Refused)?;
        let body = grant.body.record_b64url.len() + grant.body.payload_b64url.len();
        rendered += body + serde_json::to_vec(&render(&payload, &Names::default()))?.len();
        containers += (body + AROUND) * 4 / 3;
    }
    Ok(rendered.max(containers))
}

impl OptionGrantContainer {
    pub(super) fn wire(&self) -> Value {
        let mut value = json!({
            "grant_id": self.grant_id,
            "container_b64url": URL_SAFE_NO_PAD.encode(&self.container),
        });
        if let Some(section) = &self.section {
            value["section"] = json!(section);
        }
        value
    }
}
