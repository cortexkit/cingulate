//! A permission for an hour that starts when the person says yes.
//!
//! A card can wait for a day, so a permission that was prepared with the question
//! would be over before the answer. Instead the card names one of its lasting
//! permissions. The person's device, Approvals and the guard each build the same
//! record from it and from the time of the yes. Only that time travels with the
//! signature.

use cortexkit_fleet_records::Grant;

use crate::{
    decode::lower_hex, Decision, GrantInput, GrantPayload, Holder, Refusal, RowInput, SubjectKind,
    MAX_SAFE_INTEGER,
};

const HOUR_MS: i64 = 3_600_000;

/// The permission of `base` for one hour from `issued_at_ms`, the time of the yes.
///
/// `base` and `payload` are a lasting permission on the same card, with the decision
/// `use`: one Fonso without its workers may use one saved secret on one computer, and
/// nothing is replaced.
/// `grant_id` is the new record's own id. The result differs from the base in this id,
/// the times and the payload's digest. The hour ends exactly one hour after
/// `issued_at_ms`, and the record can't be delivered after that.
///
/// The base's bytes must have been checked before, for example by [`GrantPayload::decode`]
/// and `Record::decode`. The refusal names the member that doesn't fit; `issued_at_ms`
/// also if it lies before the base's own.
pub fn hour_grant(
    base: &Grant,
    payload: &GrantPayload,
    grant_id: &str,
    issued_at_ms: i64,
) -> Result<(Grant, GrantPayload), Refusal> {
    if !lower_hex(grant_id, 32) || grant_id == base.id {
        return Err(Refusal::invalid("grant_id"));
    }
    if base.id != payload.grant_id || base.payload_digest != payload.payload_digest() {
        return Err(Refusal::new("payload_digest_mismatch", "payload_digest"));
    }
    if payload.decision != Decision::Use {
        return Err(Refusal::invalid("decision"));
    }
    if payload.computers.len() != 1 {
        return Err(Refusal::invalid("computers"));
    }
    if payload.expires_at_ms.is_some() {
        return Err(Refusal::invalid("expires_at_ms"));
    }
    if !payload.replaces.is_empty() {
        return Err(Refusal::invalid("replaces"));
    }
    let [row] = payload.rows.as_slice() else {
        return Err(Refusal::invalid("rows"));
    };
    if row.subject().kind != SubjectKind::Secret {
        return Err(Refusal::invalid("rows[0].subject.kind"));
    }
    if !matches!(
        row.holder(),
        Holder::Agent {
            workers: Some(false),
            ..
        }
    ) {
        return Err(Refusal::invalid("rows[0].holder"));
    }
    let ends_at_ms = issued_at_ms
        .checked_add(HOUR_MS)
        .filter(|end| *end <= MAX_SAFE_INTEGER);
    let times = u64::try_from(issued_at_ms)
        .ok()
        .filter(|issued| *issued >= base.issued_at_ms)
        .zip(ends_at_ms);
    let Some((issued, ends_at_ms)) = times else {
        return Err(Refusal::invalid("issued_at_ms"));
    };
    let input: RowInput = row.input.clone();
    let hour = GrantPayload::encode(
        GrantInput {
            grant_id: grant_id.into(),
            issuer: payload.issuer.clone(),
            decision: payload.decision,
            rows: vec![input],
            computers: payload.computers.clone(),
            expires_at_ms: Some(ends_at_ms),
            replaces: vec![],
        },
        issued_at_ms,
    )?;
    let record = Grant {
        id: grant_id.into(),
        payload_digest: hour.payload_digest(),
        issued_at_ms: issued,
        deliver_until_ms: issued + HOUR_MS as u64,
        ..base.clone()
    };
    Ok((record, hour))
}
