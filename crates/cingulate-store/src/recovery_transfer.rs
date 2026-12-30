use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cingulate_decode::{approval_signature_bytes, VaultRecoveryTransfer};
use cingulate_statements::{Body, Device, RecoveryTransferAnswer};

use crate::principal::VAULT;
use crate::*;

const MAX_CLOCK_LEAD_MS: i64 = 120_000;
const ENDED: &str = "vault_recovery_transfer.expires_at_ms has passed";

pub(crate) enum Filing {
    Repeat(Box<ElicitationRecord>),
    Deadline(i64),
}

fn filing_conflict() -> Error {
    refuse(
        "elicitation_request_conflict",
        "recovery transfer request id is already used",
    )
}

pub(crate) fn guard_key(tx: &Connection, owner: &str, key: Option<&str>) -> Result<()> {
    if let Some(key) = key {
        let taken: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM elicitation_records
             WHERE owner=?1 AND dedup_key=?2 AND vault_recovery_transfer=1)",
            params![owner, key],
            |row| row.get(0),
        )?;
        if taken {
            return Err(filing_conflict());
        }
    }
    Ok(())
}

pub(crate) fn filing(
    tx: &Connection,
    identity: &RequestIdentity,
    request: &ConsentRequest,
    transfer: &VaultRecoveryTransfer,
    now_ms: i64,
) -> Result<Filing> {
    let vault_owner = serde_json::from_str::<(&str, &str)>(&identity.owner)
        .is_ok_and(|owner| owner == (VAULT, ""));
    if identity.requester != VAULT || !vault_owner {
        return Err(refuse(
            "elicitation_requester_refused",
            "only the vault can file a recovery transfer",
        ));
    }
    request.validate().map_err(Error::Refused)?;
    let existing: Option<String> = tx
        .query_row(
            "SELECT elicitation_id FROM elicitation_records WHERE owner=?1 AND dedup_key=?2
         ORDER BY CAST(substr(elicitation_id,4) AS INTEGER) DESC LIMIT 1",
            params![identity.owner, request.dedup_key],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(id) = existing {
        return match load(tx, &id)? {
            Some(record) if record.request.vault_recovery_transfer.as_ref() == Some(transfer) => {
                Ok(Filing::Repeat(Box::new(record)))
            }
            _ => Err(filing_conflict()),
        };
    }
    let statement = transfer.statement().map_err(Error::Refused)?;
    let Body::RecoveryTransfer(signed) = statement.body() else {
        unreachable!("statement checked above")
    };
    if signed.expires_at_ms as i64 <= now_ms {
        return Err(refuse("elicitation_expired", ENDED));
    }
    if signed.issued_at_ms as i64 > now_ms.saturating_add(MAX_CLOCK_LEAD_MS) {
        return Err(refuse(
            "elicitation_invalid_request",
            "vault_recovery_transfer.issued_at_ms is too far ahead",
        ));
    }
    Ok(Filing::Deadline(signed.expires_at_ms as i64))
}

/// A route the handler identified from the daemon's authenticated connection
/// metadata, not from claims in the answer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RecoveryTransferRoute {
    LocalDesktop,
    Phone { device: String },
}

impl RecoveryTransferRoute {
    pub fn named_by(&self, transfer: &VaultRecoveryTransfer) -> bool {
        match self {
            Self::LocalDesktop => transfer.local_desktop,
            Self::Phone { device } => transfer.names_device(device),
        }
    }

    fn wire(&self) -> Value {
        match self {
            Self::LocalDesktop => json!({"kind":"local_desktop"}),
            Self::Phone { device } => json!({"kind":"phone","device":device,"build":"production"}),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferChoice<'a> {
    Allow {
        envelope: &'a str,
        signature: &'a str,
    },
    Decline,
}

#[doc(hidden)]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredAnswer {
    route: RecoveryTransferRoute,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signed: Option<SignedAnswer>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct SignedAnswer {
    envelope_b64url: String,
    signature_b64url: String,
    envelope_sha256: String,
}

impl StoredAnswer {
    fn matches(&self, route: &RecoveryTransferRoute, choice: Option<TransferChoice<'_>>) -> bool {
        &self.route == route
            && match (&self.signed, choice) {
                (None, Some(TransferChoice::Decline)) => true,
                (
                    Some(signed),
                    Some(TransferChoice::Allow {
                        envelope,
                        signature,
                    }),
                ) => signed.envelope_b64url == envelope && signed.signature_b64url == signature,
                _ => false,
            }
    }
}

impl ConsentStore {
    /// Validate and write under the same lock. Refused first answers must not
    /// change the record, history, or the notifications and feed entries for a decision.
    pub fn answer_recovery_transfer(
        &self,
        id: &str,
        route: RecoveryTransferRoute,
        choice: Option<TransferChoice<'_>>,
        now_ms: i64,
    ) -> Result<Mutation<AnswerOutcome>> {
        self.transaction(|tx| {
            let reply = |value| {
                Ok(Mutation {
                    value,
                    settlements: vec![],
                })
            };
            let Some(mut record) = load_for_apps(tx, id, now_ms)? else {
                return reply(AnswerOutcome::NotFound);
            };
            let Some(transfer) = &record.request.vault_recovery_transfer else {
                return reply(AnswerOutcome::NotFound);
            };
            if !route.named_by(transfer) {
                return reply(AnswerOutcome::NotFound);
            }
            match record.state {
                State::Answered => {
                    return reply(
                        if record
                            .recovery_transfer_answer
                            .as_ref()
                            .is_some_and(|answer| answer.matches(&route, choice))
                        {
                            AnswerOutcome::AlreadyAnswered(record)
                        } else {
                            AnswerOutcome::Conflict(record)
                        },
                    );
                }
                State::Withdrawn => return reply(AnswerOutcome::Conflict(record)),
                _ => {}
            }
            if record.state == State::Expired
                || !record.expires_at_ms.is_some_and(|end| now_ms < end)
            {
                return Err(refuse("elicitation_expired", ENDED));
            }
            let invalid = |message| refuse("elicitation_invalid_answer", message);
            let (id, signed) = match choice {
                Some(TransferChoice::Decline) => ("decline", None),
                Some(TransferChoice::Allow {
                    envelope,
                    signature,
                }) => {
                    let statement = transfer.statement().map_err(Error::Refused)?;
                    let answer = RecoveryTransferAnswer::decode_b64url(envelope, &statement)
                        .map_err(|_| invalid("invalid recovery transfer envelope"))?;
                    let on_route = match (&route, answer.device()) {
                        (RecoveryTransferRoute::LocalDesktop, Device::ApprovalKey(_)) => true,
                        (RecoveryTransferRoute::Phone { device }, Device::Pairing(signer)) => {
                            device == signer
                        }
                        _ => false,
                    };
                    if !on_route
                        || answer.issued_at_ms as i64 > now_ms.saturating_add(MAX_CLOCK_LEAD_MS)
                    {
                        return Err(invalid(
                            "recovery transfer envelope does not match the answering route or time",
                        ));
                    }
                    approval_signature_bytes(Some(signature)).map_err(invalid)?;
                    let bytes = URL_SAFE_NO_PAD
                        .decode(envelope)
                        .map_err(|_| invalid("invalid recovery transfer envelope"))?;
                    (
                        "allow",
                        Some(SignedAnswer {
                            envelope_b64url: envelope.to_owned(),
                            signature_b64url: signature.to_owned(),
                            envelope_sha256: format!("{:x}", Sha256::digest(bytes)),
                        }),
                    )
                }
                None => {
                    return Err(invalid(
                        "a recovery transfer takes a signed allow or an unsigned decline",
                    ))
                }
            };
            match &route {
                RecoveryTransferRoute::LocalDesktop => {
                    record.answered_surface = Some("operator_app".into())
                }
                RecoveryTransferRoute::Phone { device } => {
                    record.answered_device = Some(device.clone())
                }
            }
            record.recovery_transfer_answer = Some(StoredAnswer { route, signed });
            self.commit_answer(tx, &mut record, id, now_ms, None)?;
            Ok(Mutation {
                settlements: vec![record.clone()],
                value: AnswerOutcome::Answered(record),
            })
        })
    }
}

impl ElicitationRecord {
    pub fn recovery_transfer_envelope_sha256(&self) -> Option<&str> {
        Some(
            &self
                .recovery_transfer_answer
                .as_ref()?
                .signed
                .as_ref()?
                .envelope_sha256,
        )
    }
}

pub(crate) fn requester_answer(record: &ElicitationRecord, value: &mut Value) {
    if let Some(answer) = &record.recovery_transfer_answer {
        value["answered_route"] = answer.route.wire();
        if let Some(signed) = &answer.signed {
            value["envelope_b64url"] = json!(signed.envelope_b64url);
            value["signature_b64url"] = json!(signed.signature_b64url);
        }
    }
}

#[cfg(test)]
pub(crate) fn sample_filing() -> (Value, i64) {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/vault-recovery-transfer-statements-v1/statements.json"
    ))
    .unwrap();
    let case = &vectors["cases"][0];
    (
        json!({"kind":"vault_recovery_transfer", "dedup_key":case["facts"]["request_id"],
           "vault_recovery_transfer":{"statement_b64url":case["statement_b64url"],"eligible_devices":[],"local_desktop":true}}),
        case["facts"]["issued_at_ms"].as_i64().unwrap(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::ScratchDir;

    #[test]
    fn no_other_card_can_take_the_key_of_a_transfer() {
        let scratch = ScratchDir::new("cingulate-transfer-key");
        let descriptor = crate::storage_descriptor(None, scratch.path().to_str().unwrap());
        let (store, _) = ConsentStore::open(&descriptor, 0).unwrap();
        let (filing, now) = sample_filing();
        let key = filing["dedup_key"].clone();
        let vault = RequestIdentity {
            quick_session: false,
            owner: json!([VAULT, ""]).to_string(),
            requester: VAULT.into(),
            subject: Subject {
                agent_id: None,
                head_agent_id: String::new(),
                label: "Credential Vault".into(),
                via_worker: false,
                worker_title: None,
                federated: None,
            },
            resolved_name: None,
            asker: None,
            head: None,
            project_id: None,
        };
        let transfer = store
            .create(&vault, ConsentRequest::decode(filing).unwrap(), now)
            .unwrap()
            .record;
        let mut other: Value = serde_json::from_str(include_str!(
            "../../../test-vectors/elicitation-request-v1/valid/app-grant-once.json"
        ))
        .unwrap();
        other["dedup_key"] = key;
        let refused = store.create(&vault, ConsentRequest::decode(other).unwrap(), now);
        assert!(
            matches!(&refused, Err(Error::Refused(refusal)) if refusal.code == "elicitation_request_conflict")
        );
        let kept = store.get_phone(&transfer.elicitation_id, now).unwrap();
        assert_eq!(kept.unwrap().state, State::Pending);
    }
}
