use cingulate_statements::{Body, Statement, StatementError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{lowercase_hex, words::card_phrase, ConsentRequest, Refusal};

const KIND: &str = "vault_recovery_transfer";
const TITLE: &str = "Recovery key for another computer";
const OPENS: &str = "Any cloud backup or copy of a vault that this key protects, including keys in it that are kept on one computer only";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VaultRecoveryTransfer {
    pub statement_b64url: String,
    pub eligible_devices: Vec<String>,
    pub local_desktop: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Filing {
    #[serde(rename = "kind")]
    _kind: String,
    dedup_key: String,
    vault_recovery_transfer: VaultRecoveryTransfer,
}

fn invalid(field: &str) -> Refusal {
    Refusal::invalid(format!("invalid {KIND} {field}"))
}

impl VaultRecoveryTransfer {
    pub fn statement(&self) -> Result<Statement, Refusal> {
        match Statement::decode_b64url(&self.statement_b64url) {
            Ok(statement) if matches!(statement.body(), Body::RecoveryTransfer(_)) => Ok(statement),
            Ok(_) | Err(StatementError::UnknownVersion) => Err(invalid("statement version")),
            Err(StatementError::RecoveryTransfer(member)) => Err(invalid(member)),
            Err(_) => Err(invalid("statement_b64url")),
        }
    }

    pub fn names_device(&self, device: &str) -> bool {
        self.eligible_devices
            .binary_search_by(|named| named.as_str().cmp(device))
            .is_ok()
    }
}

pub(super) fn decode(body: Value) -> Result<ConsentRequest, Refusal> {
    let Filing {
        dedup_key,
        vault_recovery_transfer,
        ..
    } = serde_json::from_value(body).map_err(|_| invalid("filing fields"))?;
    let statement = vault_recovery_transfer.statement()?;
    let Body::RecoveryTransfer(transfer) = statement.body() else {
        unreachable!("statement checked above")
    };
    let prompt = format!(
        "Give the recovery key of {} to {}?",
        transfer.sender.name, transfer.receiver.name
    );
    let (sender_id, receiver_id) = transfer.short_ids();
    let displayed_id = |id: String| {
        if id.len() == 8 {
            format!("…{id}")
        } else {
            id
        }
    };
    let (sender_id, receiver_id) = (displayed_id(sender_id), displayed_id(receiver_id));
    let sender = &transfer.sender.name;
    let receiver = &transfer.receiver.name;
    let fixed = |code| card_phrase(code, None);
    let phrase = |code, values| card_phrase(code, Some(values));
    let normalized = json!({
        "kind": KIND, "dedup_key": dedup_key, "vault_recovery_transfer": vault_recovery_transfer,
        "title": TITLE, "prompt": prompt,
        "facts": [
            {"label":"From", "value":format!("{sender} ({sender_id})")},
            {"label":"To", "value":format!("{receiver} ({receiver_id})")},
            {"label":"What it opens", "value":OPENS},
            {"label":"Later", "value":format!("Removing {receiver} doesn't take the key back")},
        ],
        "options": [{"id":"allow", "label":"Give recovery key", "effect":"grant"},
                    {"id":"decline", "label":"Decline", "effect":"decline"}],
        "default":"decline", "on_expiry":"deny", "urgency":"normal", "material_damage":false,
        "late_execution":"notify_only", "scope":{}, "target":{"kind":KIND, "label":TITLE}
    });
    let words = json!({
        "title": fixed("recovery_transfer"),
        "target": {"label":fixed("recovery_transfer")},
        "prompt": phrase("give_recovery_key_question", json!({"sender":sender,"receiver":receiver})),
        "facts": [
            {"label":fixed("recovery_transfer_from"), "value":phrase("computer_with_id", json!({"computer":sender,"id":sender_id}))},
            {"label":fixed("recovery_transfer_to"), "value":phrase("computer_with_id", json!({"computer":receiver,"id":receiver_id}))},
            {"label":fixed("recovery_transfer_opens"), "value":fixed("recovery_key_opens")},
            {"label":fixed("recovery_transfer_later"), "value":phrase("recovery_key_stays", json!({"receiver":receiver}))},
        ],
        "options": {
            "allow":{"label":fixed("give_recovery_key")},
            "decline":{"label":fixed("decline")},
        },
    });
    let mut request: ConsentRequest =
        serde_json::from_value(normalized).map_err(|_| invalid("card fields"))?;
    request.validate()?;
    request.words = Some(crate::words::decode(&request, None, words)?);
    Ok(request)
}

pub(super) fn validate(request: &ConsentRequest) -> Result<(), Refusal> {
    let body = match (&request.vault_recovery_transfer, request.kind.as_str()) {
        (Some(body), KIND) => body,
        (None, KIND) => return Err(invalid("body is required")),
        (Some(_), _) => return Err(invalid("body requires vault_recovery_transfer kind")),
        (None, _) => return Ok(()),
    };
    let statement = body.statement()?;
    let Body::RecoveryTransfer(transfer) = statement.body() else {
        unreachable!("statement checked above")
    };
    if request.dedup_key.as_deref() != Some(&transfer.request_id) {
        return Err(invalid("dedup_key must match request_id"));
    }
    let devices = &body.eligible_devices;
    if devices.len() > 32
        || devices.iter().any(|device| !lowercase_hex(device, 32))
        || devices.windows(2).any(|pair| pair[0] >= pair[1])
    {
        return Err(invalid(
            "eligible_devices must be sorted unique fingerprints",
        ));
    }
    if devices.is_empty() && !body.local_desktop {
        return Err(invalid("needs an eligible phone or the local desktop"));
    }
    if request.expires_in_ms.is_some()
        || request.default != "decline"
        || request.on_expiry != "deny"
        || request.require_presence.is_some()
        || !request
            .options
            .iter()
            .map(|option| {
                (
                    option.id.as_str(),
                    option.effect.as_str(),
                    option.require_presence,
                )
            })
            .eq([("allow", "grant", false), ("decline", "decline", false)])
    {
        return Err(invalid(
            "uses a signed allow, a default decline, and the statement deadline",
        ));
    }
    Ok(())
}
