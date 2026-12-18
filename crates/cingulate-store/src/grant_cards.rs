use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_decode::{GrantLocalAnswer, GrantRequest};
use rusqlite::{params, Connection};

use crate::{
    record::BatchGrantContainer, refuse, AnswerProvenance, ElicitationRecord, Error, GrantApproval,
    Result, State,
};

type Container = (String, Vec<u8>);

fn invalid(message: &str) -> Error {
    refuse("elicitation_invalid_answer", message)
}

pub(super) fn containers(
    record: &ElicitationRecord,
    choice: &str,
    approval: GrantApproval<'_>,
) -> Result<Vec<Container>> {
    let result = match (&record.request.grant, choice, approval) {
        (Some(GrantRequest::Single(grant)), "approve", GrantApproval::Card(signature)) => {
            vec![grant.signed_container(signature).map_err(Error::Refused)?]
        }
        (Some(GrantRequest::Single(_)), "approve", _) => {
            return Err(invalid("grant approval requires grantSignature"))
        }
        (_, _, GrantApproval::Card(_)) => {
            return Err(invalid("grantSignature requires a grant approval"))
        }
        (Some(grant), _, _) if grant.alternatives() || grant.batch() => {
            let entries = grant.backed_entries(choice).map_err(Error::Refused)?;
            let signatures = match approval {
                GrantApproval::GrantCard(signatures)
                    if !entries.is_empty() && signatures.len() == entries.len() =>
                {
                    signatures
                }
                GrantApproval::GrantCard(_) => {
                    return Err(invalid(
                        "grantSignatures must contain exactly one signature per chosen record",
                    ))
                }
                _ if entries.is_empty() => return Ok(vec![]),
                _ => return Err(invalid("approving fleet records requires grantSignatures")),
            };
            entries
                .into_iter()
                .map(|(id, entry)| {
                    let signature = signatures
                        .iter()
                        .find(|(signed, _)| id == *signed)
                        .ok_or_else(|| {
                            invalid("grantSignatures must name every chosen record's grant_id")
                        })?;
                    entry.signed_container(&signature.1).map_err(Error::Refused)
                })
                .collect::<Result<_>>()?
        }
        (_, _, GrantApproval::GrantCard(_)) => {
            return Err(invalid("grantSignatures requires approving fleet records"))
        }
        _ => vec![],
    };
    Ok(result)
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

fn load(conn: &Connection, record: &ElicitationRecord, id: &str) -> Result<Vec<u8>> {
    Ok(conn.query_row(
        "SELECT container FROM grant_card_outbox WHERE elicitation_id=?1 AND grant_id=?2",
        params![record.elicitation_id, id],
        |row| row.get(0),
    )?)
}

pub(super) fn matches(
    conn: &Connection,
    record: &ElicitationRecord,
    containers: &[Container],
) -> Result<bool> {
    for (id, bytes) in containers {
        if load(conn, record, id)? != *bytes {
            return Ok(false);
        }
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
                container_b64url: URL_SAFE_NO_PAD.encode(load(conn, record, id)?),
            })
        })
        .collect::<Result<_>>()?;
    Ok(Some(containers))
}
