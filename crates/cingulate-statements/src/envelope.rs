use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};

use crate::{
    common::{lowercase_hex, MAX_SAFE_INTEGER},
    statement::{sha256, Kind},
    Duration, EnvelopeError, Statement, StatementSet,
};

/// The vault and Approvals refuse a longer envelope.
pub(crate) const MAX_BYTES: usize = 16_384;

/// How the envelope names the device that signs it. Fleet statements
/// ([`Statement::is_fleet`]) need the approval key and vault access needs the
/// pairing. Recovery transfers accept either, depending on where the person answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Device<'a> {
    /// The phone's route or pairing fingerprint: 32 lowercase hex characters.
    Pairing(&'a str),
    /// SHA-256 of the device's public approval key: 64 lowercase hex characters.
    ApprovalKey(&'a str),
}

/// The document a device signs to approve statements.
///
/// Sign [`bytes`](Self::bytes) as they are and send exactly those: the vault
/// checks the signature over them and refuses any other spelling of the same
/// JSON.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    bytes: Vec<u8>,
}

impl Envelope {
    /// Approve statements of a card for `duration`.
    ///
    /// `allowed` are positions in the set, and the envelope lists them in the
    /// order given. What isn't listed counts as declined. An automation needs all
    /// of its statements, so its envelope must name every one.
    ///
    /// `duration` must be one that every allowed statement offers; take the
    /// choices from the statements, never from a list in the app.
    ///
    /// `issued_at_ms` must be within 120 seconds of the vault's clock, which only
    /// the vault can check. Build the envelope when the person presses the
    /// button, not when the card opens, and use the computer's time (the card's
    /// `servedAtMs` plus the time since it arrived), not the phone's clock.
    pub fn secret_use(
        set: &StatementSet,
        allowed: &[usize],
        duration: Duration,
        device: Device<'_>,
        issued_at_ms: u64,
    ) -> Result<Self, EnvelopeError> {
        let statements = set.statements();
        // A set is of one kind and one mode, so its first statement speaks for all.
        let first = &statements[0];
        if !matches!(
            first.kind(),
            Kind::AgentSecret | Kind::LocalProgram | Kind::Automation
        ) {
            return Err(EnvelopeError::StatementKind);
        }
        let fingerprint = fingerprint(device, first.is_fleet())?;
        let repeated = |(i, position): (usize, &usize)| allowed[..i].contains(position);
        if allowed.is_empty()
            || allowed.iter().any(|position| *position >= statements.len())
            || allowed.iter().enumerate().any(repeated)
        {
            return Err(EnvelopeError::Selection);
        }
        if first.kind() == Kind::Automation && allowed.len() != statements.len() {
            return Err(EnvelopeError::Partial);
        }
        let allowed: Vec<_> = allowed
            .iter()
            .map(|&position| &statements[position])
            .collect();
        if allowed
            .iter()
            .any(|statement| !statement.durations().contains(&duration))
        {
            return Err(EnvelopeError::Duration);
        }
        check_time(issued_at_ms, set.expires_at_ms())?;
        let lifetime_ms = match duration {
            Duration::Once => Some(600_000),
            Duration::Hour => Some(3_600_000),
            Duration::Session => Some(86_400_000),
            Duration::Permanent | Duration::Version => None,
        };
        let grant_expires_at_ms = lifetime_ms.map_or(0, |lifetime_ms| issued_at_ms + lifetime_ms);
        if grant_expires_at_ms > MAX_SAFE_INTEGER {
            return Err(EnvelopeError::IssuedAt);
        }
        let items: Vec<_> = allowed
            .iter()
            .map(|statement| {
                json!({
                    "request_id": statement.request_id(),
                    "statement_sha256": statement.sha256(),
                })
            })
            .collect();
        Self::encode(&json!({
            "v": "ck-secret-use-envelope/v1",
            "items": items,
            "decision": "allow",
            "duration": duration.as_str(),
            "grant_expires_at_ms": grant_expires_at_ms,
            "device_fingerprint": fingerprint,
            "issued_at_ms": issued_at_ms,
        }))
    }

    /// Approve one vault access statement. It has no durations.
    ///
    /// `issued_at_ms` must be within 120 seconds of the vault's clock, which only
    /// the vault can check. Build the envelope when the person presses the
    /// button, not when the card opens, and use the computer's time (the card's
    /// `servedAtMs` plus the time since it arrived), not the phone's clock.
    pub fn vault_access(
        statement: &Statement,
        device: Device<'_>,
        issued_at_ms: u64,
    ) -> Result<Self, EnvelopeError> {
        if statement.kind() != Kind::VaultAccess {
            return Err(EnvelopeError::StatementKind);
        }
        let fingerprint = fingerprint(device, false)?;
        check_time(issued_at_ms, statement.expires_at_ms())?;
        Self::encode(&json!({
            "v": "ck-vault-access-envelope/v1",
            "request_id": statement.request_id(),
            "statement_sha256": statement.sha256(),
            "decision": "allow",
            "issued_at_ms": issued_at_ms,
            "device_fingerprint": fingerprint,
        }))
    }

    /// The canonical JSON to sign.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The same bytes as unpadded base64url, for `envelope_b64url`.
    pub fn b64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.bytes)
    }

    /// Lowercase hex SHA-256 of the bytes, as `envelope_sha256` on the answered
    /// card.
    pub fn sha256(&self) -> String {
        sha256(&self.bytes)
    }

    pub(crate) fn encode(envelope: &Value) -> Result<Self, EnvelopeError> {
        let bytes = serde_jcs::to_vec(envelope).expect("strings and whole numbers encode");
        if bytes.len() > MAX_BYTES {
            return Err(EnvelopeError::TooLarge);
        }
        Ok(Self { bytes })
    }
}

fn fingerprint<'a>(device: Device<'a>, fleet: bool) -> Result<&'a str, EnvelopeError> {
    let (value, length) = match (device, fleet) {
        (Device::Pairing(value), false) => (value, 32),
        (Device::ApprovalKey(value), true) => (value, 64),
        _ => return Err(EnvelopeError::DeviceKind),
    };
    if !lowercase_hex(value, length) {
        return Err(EnvelopeError::Fingerprint);
    }
    Ok(value)
}

fn check_time(issued_at_ms: u64, earliest_end_ms: u64) -> Result<(), EnvelopeError> {
    if issued_at_ms > MAX_SAFE_INTEGER || issued_at_ms >= earliest_end_ms {
        return Err(EnvelopeError::IssuedAt);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_envelope_above_the_limit_is_refused() {
        // Sixteen items stay far below the limit, so only the encoder itself can
        // show it. `{"a":""}` adds eight bytes to the text.
        let text = |length: usize| json!({ "a": "x".repeat(length - 8) });
        assert!(Envelope::encode(&text(MAX_BYTES)).is_ok());
        assert_eq!(
            Envelope::encode(&text(MAX_BYTES + 1)),
            Err(EnvelopeError::TooLarge)
        );
    }
}
