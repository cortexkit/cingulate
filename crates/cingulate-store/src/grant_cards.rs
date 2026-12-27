use std::collections::BTreeSet;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_decode::{
    ConsentRequest, FlowInstallSecrets, GrantCardBody, GrantLocalAnswer, GrantRequest,
};
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::{
    chooses_grant, option_grants, record::BatchGrantContainer, refuse, AnswerProvenance,
    CardAnswerRefusal, ElicitationRecord, Error, GrantApproval, RequestIdentity, Result, State,
    Subject,
};

type Container = (String, Vec<u8>);

fn invalid(message: &str) -> Error {
    refuse("elicitation_invalid_answer", message)
}

/// Refuse a new card for a permission that has already ended: nobody could use
/// what the person approves on it.
pub(super) fn refuse_ended_filing(
    request: &ConsentRequest,
    install: Option<&FlowInstallSecrets>,
    now_ms: i64,
) -> Result<()> {
    let records = request.grant.iter().flat_map(|grant| {
        let entries = grant.entries().iter().enumerate();
        entries.map(|(index, entry)| (grant.entry_path(index), entry))
    });
    let install_grants = install.iter().flat_map(|install| {
        install.grants.iter().map(|grant| {
            let path = format!("flow_install.secrets[{}].grant", grant.index);
            (path, &grant.body)
        })
    });
    for (path, entry) in records.chain(install_grants) {
        if entry.ended(now_ms).map_err(Error::Refused)? {
            return Err(refuse(
                "elicitation_invalid_request",
                &format!("{path}.payload_b64url.expires_at_ms: has passed"),
            ));
        }
    }
    let behind_options = request.option_grants().map_err(Error::Refused)?;
    if let Some(grant) = option_grants::ended(&behind_options, now_ms)? {
        return Err(refuse(
            "elicitation_invalid_request",
            &format!("{}: has passed", grant.expiry_field()),
        ));
    }
    Ok(())
}

/// Refuse to sign a permission that ended while its card was open. The card
/// stays open, because its other choices can still be right.
pub(super) fn refuse_ended_approval(
    request: &ConsentRequest,
    install: Option<&FlowInstallSecrets>,
    choice: &str,
    now_ms: i64,
) -> Result<()> {
    let approved: Vec<&GrantCardBody> = match &request.grant {
        Some(GrantRequest::Single(entry)) if choice == "approve" => vec![entry],
        Some(grant) => {
            let signed = grant.signed_things(choice).map_err(Error::Refused)?;
            signed.records.into_iter().map(|(_, entry)| entry).collect()
        }
        None if chooses_grant(request, choice) => install
            .iter()
            .flat_map(|install| install.grants.iter().map(|grant| &grant.body))
            .collect(),
        None => vec![],
    };
    for entry in approved {
        if entry.ended(now_ms).map_err(Error::Refused)? {
            return Err(refuse(
                "elicitation_expired",
                "this choice's permission has ended; the card stays open for its other choices",
            ));
        }
    }
    Ok(())
}

pub(super) fn containers(
    record: &ElicitationRecord,
    choice: &str,
    approval: GrantApproval<'_>,
) -> Result<Vec<Container>> {
    let result = match (&record.request.grant, choice, approval) {
        (Some(GrantRequest::Single(grant)), "approve", GrantApproval::Card(signature)) => {
            vec![grant
                .signed_container(signature, None)
                .map_err(Error::Refused)?]
        }
        (Some(GrantRequest::Single(_)), "approve", _) => {
            return Err(invalid("grant approval requires grantSignature"))
        }
        (_, _, GrantApproval::Card(_)) => {
            return Err(invalid("grantSignature requires a grant approval"))
        }
        (Some(grant), _, _) if grant.chosen_hour(choice).is_some() => {
            let GrantApproval::Hour(signature, issued_at_ms) = approval else {
                return Err(invalid("an hour from the yes requires its signature"));
            };
            // Without a record the time is before the card, see `hour_refusal`.
            grant
                .hour_record(issued_at_ms)
                .map_err(Error::Refused)?
                .map(|entry| entry.signed_container(signature, None))
                .transpose()
                .map_err(Error::Refused)?
                .into_iter()
                .collect()
        }
        (_, _, GrantApproval::Hour(..)) => {
            return Err(invalid(
                "issuedAtMs requires the choice of an hour from the yes",
            ))
        }
        (Some(grant), _, _) if grant.alternatives() || grant.batch() => {
            let signed = grant.signed_things(choice).map_err(Error::Refused)?;
            match approval {
                GrantApproval::GrantCard(signatures) => {
                    signatures.containers(&signed).map_err(Error::Refused)?
                }
                _ if signed.records.is_empty() => return Ok(vec![]),
                _ => return Err(invalid("approving fleet records requires their signatures")),
            }
        }
        (_, _, GrantApproval::GrantCard(_)) => {
            return Err(invalid(
                "signatures of fleet records require approving them",
            ))
        }
        _ => vec![],
    };
    Ok(result)
}

/// A device whose clock was wrong, or whose answer took too long, signs again.
const CLOCK_TOLERANCE_MS: i64 = 120_000;
const HOUR_MS: i64 = 3_600_000;

/// Why an open card doesn't take the signed hour. `built` is what [`containers`] made
/// of it. The card stays open for another signature.
pub(super) fn hour_refusal(
    built: &[Container],
    approval: GrantApproval<'_>,
    now_ms: i64,
) -> Option<CardAnswerRefusal> {
    let GrantApproval::Hour(_, issued_at_ms) = approval else {
        return None;
    };
    // A record was built, so the time is in range and the sums can't overflow.
    if built.is_empty() {
        Some(CardAnswerRefusal::SignedBeforeCard)
    } else if issued_at_ms > now_ms + CLOCK_TOLERANCE_MS {
        Some(CardAnswerRefusal::SignedAhead)
    } else if issued_at_ms + HOUR_MS <= now_ms {
        Some(CardAnswerRefusal::HourOver)
    } else {
        None
    }
}

pub(super) fn local_answer(
    record: &ElicitationRecord,
    choice: &str,
    provenance: AnswerProvenance<'_>,
    approval: GrantApproval<'_>,
) -> Result<Option<GrantLocalAnswer>> {
    let Some(GrantRequest::Alternatives(grant)) = &record.request.grant else {
        return match approval {
            GrantApproval::Local(_) => Err(invalid("secretUseAnswer requires a local choice")),
            _ => Ok(None),
        };
    };
    if !grant.local_choices.iter().any(|id| id == choice) {
        return match approval {
            GrantApproval::Local(_) => Err(invalid("secretUseAnswer requires a local choice")),
            _ => Ok(None),
        };
    }
    match (approval, provenance.device, provenance.surface) {
        (GrantApproval::Local(params), Some(device), _) => grant
            .local_answer(choice, Some(device), params)
            .map(Some)
            .map_err(Error::Refused),
        // The handler sets operator_app provenance after checking the local Desktop route.
        (GrantApproval::None, None, Some("operator_app")) => Ok(None),
        _ => Err(invalid(
            "a paired device's local choice requires a signed secretUseAnswer",
        )),
    }
}

/// The ids of the records that a card asks to approve.
fn record_ids(
    request: &ConsentRequest,
) -> std::result::Result<BTreeSet<String>, cingulate_decode::Refusal> {
    if let Some(grant) = &request.grant {
        let hour = match grant {
            GrantRequest::Alternatives(grant) => grant.hour.as_ref(),
            _ => None,
        };
        return Ok(grant
            .payloads()?
            .iter()
            .map(|payload| payload.grant_id().to_owned())
            .chain(hour.map(|hour| hour.grant_id.clone()))
            .collect());
    }
    if request.has_option_grants() {
        return Ok(request
            .option_grants()?
            .into_iter()
            .map(|grant| grant.grant_id)
            .collect());
    }
    Ok(request
        .retained_flow_install_secrets()?
        .into_iter()
        .flat_map(|body| body.grants)
        .map(|grant| grant.grant_id)
        .collect())
}

/// Whether a filing repeats a card. The order of its records doesn't count: a
/// requester that builds them from a set may send them in another order.
fn same_filing(card: &ElicitationRecord, request: &ConsentRequest, subject: &Subject) -> bool {
    let mut card = card.clone();
    let mut request = request.clone();
    for grant in [&mut card.request.grant, &mut request.grant] {
        if let Some(grant) = grant {
            // Unsigned and only for display, see `same_content`.
            grant.set_subject_names(None);
        }
        let records = match grant {
            Some(GrantRequest::Alternatives(grant)) => &mut grant.alternatives,
            Some(GrantRequest::Batch(grant)) => &mut grant.records,
            _ => continue,
        };
        records.sort_by(|a, b| a.record_b64url.cmp(&b.record_b64url));
    }
    if request.grant.is_some() && request.grant == card.request.grant {
        // The filer can't send these texts: they are made from the records, in
        // the order in which they were filed.
        request.title.clone_from(&card.request.title);
        request.prompt.clone_from(&card.request.prompt);
        request.facts.clone_from(&card.request.facts);
    }
    crate::same_content(&card, &request, subject)
}

/// Refuse a filing with a record that waits on another card or was approved:
/// each record is signed and sent once, so the person could never approve the
/// second card. A requester that lost its reply and files the same again
/// without a `dedup_key` gets its open card back. A card found overdue here is
/// expired and added to `settlements`; its records are free again.
pub(super) fn find_repeat(
    conn: &Connection,
    identity: &RequestIdentity,
    request: &ConsentRequest,
    now_ms: i64,
    settlements: &mut Vec<ElicitationRecord>,
) -> Result<Option<ElicitationRecord>> {
    let filed = record_ids(request).map_err(Error::Refused)?;
    for id in &filed {
        let approved: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM grant_card_outbox WHERE grant_id=?1)",
            [id],
            |row| row.get(0),
        )?;
        if approved {
            return Err(refuse(
                "elicitation_request_conflict",
                &format!("grant {id} was already approved"),
            ));
        }
    }
    if filed.is_empty() {
        return Ok(None);
    }
    let open = crate::ids(
        conn,
        "SELECT elicitation_id FROM elicitation_records \
         WHERE state='pending' AND (grant_card=1 OR flow_install_grants=1 OR option_grants=1) ORDER BY elicitation_id",
        [],
    )?;
    for card_id in open {
        let Some(mut card) = crate::load(conn, &card_id)? else {
            continue;
        };
        let waiting = record_ids(&card.request).unwrap_or_default();
        let Some(repeated) = filed.intersection(&waiting).next() else {
            continue;
        };
        if card.expires_at_ms.is_some_and(|expiry| expiry <= now_ms) {
            crate::expire(conn, &mut card, now_ms)?;
            settlements.push(card);
            continue;
        }
        if request.dedup_key.is_none()
            && crate::check_owner(conn, &identity.owner, &card_id).is_ok()
            && same_filing(&card, request, &identity.subject)
        {
            card.request.take_names_of(request);
            crate::save(conn, &card)?;
            return Ok(Some(card));
        }
        return Err(refuse(
            "elicitation_request_conflict",
            &format!("grant {repeated} already waits for an answer on another card"),
        ));
    }
    Ok(None)
}

/// The container that was signed for one permission of an answered card.
///
/// Until 0.86, signing a permission again after its delivery deadline cleared the
/// card id of its row. It still is the person's signature for the same permission.
pub(super) fn container(conn: &Connection, card_id: &str, grant_id: &str) -> Result<Vec<u8>> {
    Ok(conn.query_row(
        "SELECT container FROM grant_card_outbox WHERE grant_id=?2 AND elicitation_id IN (?1,'')",
        [card_id, grant_id],
        |row| row.get(0),
    )?)
}

pub(super) fn matches<'a>(
    conn: &Connection,
    record: &ElicitationRecord,
    containers: impl Iterator<Item = (&'a String, &'a Vec<u8>)>,
) -> Result<bool> {
    let mut count = 0;
    for (id, bytes) in containers {
        // Only older answers have no digest. The container can change when
        // another device has already published the same permission.
        let same: Option<bool> = conn
            .query_row(
                "SELECT CASE WHEN answered_sha256 IS NULL THEN container=?3 ELSE answered_sha256=?4 END \
                 FROM grant_card_outbox WHERE elicitation_id=?1 AND grant_id=?2",
                params![record.elicitation_id, id, bytes, format!("{:x}", Sha256::digest(bytes))],
                |row| row.get(0),
            )
            .optional()?;
        if same != Some(true) {
            return Ok(false);
        }
        count += 1;
    }
    // The same option without a signature is a different, local answer. A time before
    // the card gives no record for the hour, and that isn't the answer either.
    if record.request.has_option_grants() || record.request.offers_grant_hour() {
        return Ok(conn.query_row(
            "SELECT count(*)=?2 FROM grant_card_outbox WHERE elicitation_id=?1",
            params![record.elicitation_id, count],
            |row| row.get(0),
        )?);
    }
    Ok(true)
}

pub(super) fn batch_wire(
    conn: &Connection,
    record: &ElicitationRecord,
) -> Result<Option<Vec<BatchGrantContainer>>> {
    let Some(GrantRequest::Batch(batch)) = &record.request.grant else {
        return Ok(None);
    };
    if record.state != State::Answered || record.answered_choice_id.as_deref() != Some("approve") {
        return Ok(None);
    }
    let containers = batch
        .records
        .iter()
        .map(|entry| {
            let payload = entry.payload().map_err(Error::Refused)?;
            let id = payload.grant_id();
            Ok(BatchGrantContainer {
                grant_id: id.to_owned(),
                container_b64url: URL_SAFE_NO_PAD.encode(container(
                    conn,
                    &record.elicitation_id,
                    id,
                )?),
            })
        })
        .collect::<Result<_>>()?;
    Ok(Some(containers))
}
