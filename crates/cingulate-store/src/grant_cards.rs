use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_decode::{
    ConsentRequest, FlowInstallSecrets, GrantCardBody, GrantLocalAnswer, GrantRequest,
};
use rusqlite::{params, Connection};

use crate::{
    chooses_grant, record::BatchGrantContainer, refuse, AnswerProvenance, ElicitationRecord, Error,
    GrantApproval, Result, State,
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
