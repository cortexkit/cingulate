//! The statement that approves giving a backup recovery key to another computer.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    common::{computer, lowercase_hex},
    envelope::MAX_BYTES,
    statement::safe_numbers,
    Body, Device, Envelope, EnvelopeError, Statement, StatementError,
};

pub(crate) const STATEMENT_VERSION: &str = "ck-vault-recovery-transfer-statement/v1";
const ENVELOPE_VERSION: &str = "ck-vault-recovery-transfer-envelope/v1";
const MAX_LIFETIME_MS: u64 = 3_600_000;
const MAX_NAME_CHARS: usize = 64;

/// A request to send a backup recovery key to another computer in the fleet.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecoveryTransfer {
    /// 32 lowercase hex characters, one id for each receiving key pair.
    pub request_id: String,
    pub sender: Party,
    pub receiver: Party,
    /// 32 lowercase hex characters naming the shared fleet.
    pub fleet_id: String,
    /// 32 lowercase hex characters naming the recovery key on the sender.
    pub recovery_key_id: String,
    /// SHA-256 of the one-use public key (1,184 ML-KEM bytes then 32 X25519 bytes).
    pub receive_key_sha256: String,
    /// SHA-256 of the receiver's signed request body.
    pub request_sha256: String,
    /// Issue time on the sending computer, in milliseconds since 1970.
    pub issued_at_ms: u64,
    /// Exclusive end on the sending computer, in milliseconds since 1970.
    pub expires_at_ms: u64,
}

/// A computer named in a recovery transfer. The signed name is for display only.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Party {
    /// `fed-computer:` followed by 32 lowercase hex characters.
    pub computer: String,
    /// The separately bound machine id, 32 lowercase hex characters.
    pub machine_id: String,
    /// Show this signed name exactly as written, beside the id from
    /// [`RecoveryTransfer::short_ids`]. Never use the name for routing.
    pub name: String,
}

impl RecoveryTransfer {
    /// The sender's and receiver's ids for display, in that order. Use the last
    /// eight characters, or both full fingerprints if those endings match.
    pub fn short_ids(&self) -> (String, String) {
        fn fingerprint(party: &Party) -> &str {
            party
                .computer
                .strip_prefix("fed-computer:")
                .unwrap_or(&party.computer)
        }
        fn ending(value: &str) -> &str {
            value.get(value.len().saturating_sub(8)..).unwrap_or(value)
        }
        let (sender, receiver) = (fingerprint(&self.sender), fingerprint(&self.receiver));
        let (a, b) = (ending(sender), ending(receiver));
        if a == b {
            (sender.to_owned(), receiver.to_owned())
        } else {
            (a.to_owned(), b.to_owned())
        }
    }
}

/// Prepare a roster name for signing, without Unicode normalization. Remove
/// forbidden characters, trim whitespace, keep the first 64 Unicode scalars,
/// and trim the end again. `None` means no display name remains. Readers must
/// reject an invalid signed name, not use this function to repair it for display.
pub fn clean_computer_name(name: &str) -> Option<String> {
    let filtered: String = name.chars().filter(|&ch| !forbidden(ch)).collect();
    let mut name: String = filtered
        .trim_matches(whitespace)
        .chars()
        .take(MAX_NAME_CHARS)
        .collect();
    name.truncate(name.trim_end_matches(whitespace).len());
    (!name.is_empty()).then_some(name)
}

fn forbidden(ch: char) -> bool {
    matches!(ch,
        '\u{0000}'..='\u{001f}' | '\u{007f}'..='\u{009f}' | '\u{00ad}' | '\u{061c}'
        | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}'
        | '\u{e0000}'..='\u{e007f}'
    )
}

// The whitespace set is part of the wire format, not a Unicode library default.
fn whitespace(ch: char) -> bool {
    matches!(ch,
        '\u{0009}'..='\u{000d}' | '\u{0020}' | '\u{0085}' | '\u{00a0}' | '\u{1680}'
        | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}'
        | '\u{3000}'
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Members {
    #[serde(rename = "v")]
    _v: String,
    request_id: String,
    sender: Party,
    receiver: Party,
    fleet_id: String,
    recovery_key_id: String,
    receive_key_sha256: String,
    request_sha256: String,
    issued_at_ms: u64,
    expires_at_ms: u64,
}

pub(crate) fn read(value: &Value) -> Result<RecoveryTransfer, StatementError> {
    let invalid = |member| Err(StatementError::RecoveryTransfer(member));
    let statement = Members::deserialize(value).map_err(|_| StatementError::Members)?;
    for (member, value, length) in [
        ("request_id", &statement.request_id, 32),
        ("fleet_id", &statement.fleet_id, 32),
        ("recovery_key_id", &statement.recovery_key_id, 32),
        ("receive_key_sha256", &statement.receive_key_sha256, 64),
        ("request_sha256", &statement.request_sha256, 64),
    ] {
        if !lowercase_hex(value, length) {
            return invalid(member);
        }
    }
    for (party, fields) in [
        (
            &statement.sender,
            ["sender.computer", "sender.machine_id", "sender.name"],
        ),
        (
            &statement.receiver,
            ["receiver.computer", "receiver.machine_id", "receiver.name"],
        ),
    ] {
        if !computer(&party.computer) {
            return invalid(fields[0]);
        }
        if !lowercase_hex(&party.machine_id, 32) {
            return invalid(fields[1]);
        }
        if clean_computer_name(&party.name).as_deref() != Some(party.name.as_str()) {
            return invalid(fields[2]);
        }
    }
    if statement.sender.computer == statement.receiver.computer {
        return invalid("receiver.computer");
    }
    if statement.sender.machine_id == statement.receiver.machine_id {
        return invalid("receiver.machine_id");
    }
    if !matches!(
        statement.expires_at_ms.checked_sub(statement.issued_at_ms),
        Some(1..=MAX_LIFETIME_MS)
    ) {
        return invalid("expires_at_ms");
    }
    Ok(RecoveryTransfer {
        request_id: statement.request_id,
        sender: statement.sender,
        receiver: statement.receiver,
        fleet_id: statement.fleet_id,
        recovery_key_id: statement.recovery_key_id,
        receive_key_sha256: statement.receive_key_sha256,
        request_sha256: statement.request_sha256,
        issued_at_ms: statement.issued_at_ms,
        expires_at_ms: statement.expires_at_ms,
    })
}

impl Envelope {
    /// Approve sending the recovery key to the named receiver. A phone uses
    /// its route fingerprint and signs with the consent key of its pairing, never
    /// with a key that signs without asking the person. The app on the sending
    /// computer uses the digest of its approval key and signs with that key.
    /// Use the sending computer's fresh served time, not the phone's clock.
    /// The time must fall inside the statement's window. Only the sending
    /// computer can check the answer's signature, route and current time.
    pub fn recovery_transfer(
        statement: &Statement,
        device: Device<'_>,
        issued_at_ms: u64,
    ) -> Result<Self, EnvelopeError> {
        let body = transfer_body(statement)?;
        let (fingerprint, length) = match device {
            Device::Pairing(value) => (value, 32),
            Device::ApprovalKey(value) => (value, 64),
        };
        if !lowercase_hex(fingerprint, length) {
            return Err(EnvelopeError::Fingerprint);
        }
        check_time(body, issued_at_ms)?;
        Self::encode(&json!({
            "v": ENVELOPE_VERSION,
            "decision": "allow",
            "request_id": body.request_id,
            "statement_sha256": statement.sha256(),
            "device_fingerprint": fingerprint,
            "issued_at_ms": issued_at_ms,
        }))
    }
}

/// A recovery transfer answer that names the given statement and fits its time
/// window. It does not prove who signed it or when it was sent.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecoveryTransferAnswer {
    fingerprint: String,
    /// The envelope's issue time, in milliseconds since 1970.
    pub issued_at_ms: u64,
}

impl RecoveryTransferAnswer {
    /// Read the original `envelope_b64url` from a signed allow answer. This
    /// checks only the envelope, not the signature, authenticated route or clock.
    /// For a recovery transfer statement, checks run in this order: size,
    /// encoding, number, canonical form, version, members, decision, request id,
    /// digest, fingerprint and time.
    pub fn decode_b64url(encoded: &str, statement: &Statement) -> Result<Self, EnvelopeError> {
        if encoded.len() > (MAX_BYTES * 4).div_ceil(3) {
            return Err(EnvelopeError::TooLarge);
        }
        let body = transfer_body(statement)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| EnvelopeError::Encoding)?;
        if bytes.len() > MAX_BYTES {
            return Err(EnvelopeError::TooLarge);
        }
        let value: Value = serde_json::from_slice(&bytes).map_err(|_| EnvelopeError::Encoding)?;
        if !safe_numbers(&value) {
            return Err(EnvelopeError::Number);
        }
        // Equality also rejects duplicate members, which the JSON parser collapses.
        if serde_jcs::to_vec(&value).map_err(|_| EnvelopeError::NotCanonical)? != bytes {
            return Err(EnvelopeError::NotCanonical);
        }
        let version = value
            .get("v")
            .and_then(Value::as_str)
            .ok_or(EnvelopeError::Members)?;
        if version != ENVELOPE_VERSION {
            return Err(EnvelopeError::UnknownVersion);
        }
        let answer: AnswerMembers =
            serde_json::from_value(value).map_err(|_| EnvelopeError::Members)?;
        if answer.decision != "allow" {
            return Err(EnvelopeError::Decision);
        }
        if answer.request_id != body.request_id {
            return Err(EnvelopeError::RequestId);
        }
        if answer.statement_sha256 != statement.sha256() {
            return Err(EnvelopeError::StatementDigest);
        }
        let fingerprint = answer.device_fingerprint;
        let length = fingerprint.len();
        if !matches!(length, 32 | 64) || !lowercase_hex(&fingerprint, length) {
            return Err(EnvelopeError::Fingerprint);
        }
        check_time(body, answer.issued_at_ms)?;
        Ok(Self {
            fingerprint,
            issued_at_ms: answer.issued_at_ms,
        })
    }

    /// The fingerprint claimed in the envelope, not the authenticated route.
    pub fn device(&self) -> Device<'_> {
        match self.fingerprint.len() {
            32 => Device::Pairing(&self.fingerprint),
            _ => Device::ApprovalKey(&self.fingerprint),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnswerMembers {
    #[serde(rename = "v")]
    _v: String,
    decision: String,
    request_id: String,
    statement_sha256: String,
    device_fingerprint: String,
    issued_at_ms: u64,
}

fn transfer_body(statement: &Statement) -> Result<&RecoveryTransfer, EnvelopeError> {
    match statement.body() {
        Body::RecoveryTransfer(body) => Ok(body),
        _ => Err(EnvelopeError::StatementKind),
    }
}

fn check_time(body: &RecoveryTransfer, issued_at_ms: u64) -> Result<(), EnvelopeError> {
    if !(body.issued_at_ms..body.expires_at_ms).contains(&issued_at_ms) {
        return Err(EnvelopeError::IssuedAt);
    }
    Ok(())
}
