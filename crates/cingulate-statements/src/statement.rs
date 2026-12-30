use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    common::{malformed, MAX_SAFE_INTEGER},
    flow, recovery_transfer, secret_use, vault_access, AgentSecret, Duration, FlowConnection,
    FlowCredential, FlowSecret, LocalUse, RecoveryTransfer, StatementError, VaultAccess,
};

/// One statement of the vault, read from exactly the bytes that a card carries.
///
/// Show the person what [`body`](Self::body) says, all of it. An envelope names
/// the SHA-256 of [`bytes`](Self::bytes), so the statement is never written
/// again: it has no `Serialize`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    bytes: Vec<u8>,
    body: Body,
}

/// What a statement asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Body {
    /// A saved secret for a Fonso.
    AgentSecret(AgentSecret),
    /// A password or an SSH signature for a program on one computer.
    LocalProgram(LocalUse),
    /// A saved secret for an automation.
    FlowSecret(FlowSecret),
    /// A saved key for an automation.
    FlowCredential(FlowCredential),
    /// A connection for an automation.
    FlowConnection(FlowConnection),
    /// Access of a program to the vault itself.
    VaultAccess(VaultAccess),
    /// Giving a backup recovery key to another computer.
    RecoveryTransfer(RecoveryTransfer),
}

/// A family of statements with the number after `/v`.
#[derive(Clone, Copy)]
pub(crate) enum Version {
    Use(u8),
    Local(u8),
    Flow(u8),
    Credential(u8),
    Connection(u8),
    Access,
    RecoveryTransfer,
}

impl Version {
    fn parse(v: &str) -> Option<Self> {
        Some(match v {
            "ck-secret-use-statement/v1" => Self::Use(1),
            "ck-secret-use-statement/v2" => Self::Use(2),
            "ck-secret-use-statement/v3" => Self::Use(3),
            "ck-secret-use-statement/v4" => Self::Use(4),
            "ck-secret-local-use-statement/v1" => Self::Local(1),
            "ck-secret-local-use-statement/v2" => Self::Local(2),
            "ck-secret-flow-statement/v1" => Self::Flow(1),
            "ck-secret-flow-statement/v2" => Self::Flow(2),
            "ck-secret-flow-statement/v3" => Self::Flow(3),
            "ck-secret-flow-credential-statement/v1" => Self::Credential(1),
            "ck-secret-flow-credential-statement/v2" => Self::Credential(2),
            "ck-secret-flow-connect-statement/v1" => Self::Connection(1),
            "ck-secret-flow-connect-statement/v2" => Self::Connection(2),
            "ck-vault-access-statement/v1" => Self::Access,
            recovery_transfer::STATEMENT_VERSION => Self::RecoveryTransfer,
            _ => return None,
        })
    }
}

/// A statement's body, with the first rule of today that it breaks although a
/// card stored under older rules may break it.
pub(crate) type Read = Result<(Body, Option<StatementError>), StatementError>;

/// A statement read by the rules that hold for a card which is already stored.
///
/// For the service only, which must keep old cards readable and answerable. An
/// app must use [`Statement::decode_b64url`]: it may never show a statement that
/// breaks a rule.
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct Retained {
    pub statement: Statement,
    /// The first of these that is wrong, checked in this order: request id,
    /// coverage, flow identity, durations, methods, destination.
    /// `Statement::decode` refuses with it. Flow durations and a coverage that
    /// don't read are missing from, or `Unknown` in, the statement's body.
    pub broken: Option<StatementError>,
}

/// What two statements have in common. For the service, which checks a card in
/// the order of its own refusals; an app uses `StatementSet`.
#[doc(hidden)]
#[derive(Clone, Copy, Debug)]
pub struct Relation {
    /// Both statements ask for the same kind of approval.
    pub kind: bool,
    pub vault: bool,
    pub asking_computer: bool,
    pub asker: bool,
    pub mode: bool,
}

/// What must be equal on all statements of a card.
struct Origin<'a> {
    kind: Kind,
    member_id: Option<&'a str>,
    asking_member_id: Option<&'a str>,
    asker: Asker<'a>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    AgentSecret,
    LocalProgram,
    Automation,
    VaultAccess,
    RecoveryTransfer,
}

#[derive(PartialEq)]
enum Asker<'a> {
    Agent(Option<&'a str>),
    Flow(&'a flow::FlowIdentity),
    Program(&'a str),
    Machine(&'a str),
}

impl Statement {
    /// Read a statement as a card carries it: base64url without padding.
    pub fn decode_b64url(encoded: &str) -> Result<Self, StatementError> {
        Self::decode(decode_base64(encoded)?)
    }

    /// Read a statement from its own bytes.
    pub fn decode(bytes: Vec<u8>) -> Result<Self, StatementError> {
        let retained = read(bytes)?;
        match retained.broken {
            None => Ok(retained.statement),
            Some(error) => Err(error),
        }
    }

    /// Read a statement of a card that is already stored, by the looser rules it
    /// may have been filed under. See [`Retained`].
    #[doc(hidden)]
    pub fn decode_retained(encoded: &str) -> Result<Retained, StatementError> {
        read(decode_base64(encoded)?)
    }

    pub fn body(&self) -> &Body {
        &self.body
    }

    /// Exactly the bytes that were given.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Lowercase hex SHA-256 of [`bytes`](Self::bytes).
    pub fn sha256(&self) -> String {
        sha256(&self.bytes)
    }

    /// The vault's id of the request: 64 hex characters for vault access, 32 hex
    /// characters for recovery transfer, and a ULID otherwise.
    pub fn request_id(&self) -> &str {
        match &self.body {
            Body::AgentSecret(body) => &body.request_id,
            Body::LocalProgram(body) => &body.request_id,
            Body::FlowSecret(body) => &body.request_id,
            Body::FlowCredential(body) => &body.request_id,
            Body::FlowConnection(body) => &body.request_id,
            Body::VaultAccess(body) => &body.request_id,
            Body::RecoveryTransfer(body) => &body.request_id,
        }
    }

    /// When the request ends, in milliseconds since 1970. It can't be approved
    /// from then on.
    pub fn expires_at_ms(&self) -> u64 {
        match &self.body {
            Body::AgentSecret(body) => body.request_expires_at_ms,
            Body::LocalProgram(body) => body.request_expires_at_ms,
            Body::FlowSecret(body) => body.request_expires_at_ms,
            Body::FlowCredential(body) => body.request_expires_at_ms,
            Body::FlowConnection(body) => body.request_expires_at_ms,
            Body::VaultAccess(body) => body.expires_at_ms,
            Body::RecoveryTransfer(body) => body.expires_at_ms,
        }
    }

    /// The durations to offer, in the vault's order; empty for vault access and
    /// recovery transfer, which have none. Never offer one that isn't here.
    pub fn durations(&self) -> &[Duration] {
        match &self.body {
            Body::AgentSecret(body) => &body.durations,
            Body::LocalProgram(body) => &body.durations,
            Body::FlowSecret(body) => &body.durations,
            Body::FlowCredential(body) => &body.durations,
            Body::FlowConnection(body) => &body.durations,
            Body::VaultAccess(_) | Body::RecoveryTransfer(_) => &[],
        }
    }

    /// Whether the statement uses the fleet approval mode (`mode: "fleet"`).
    /// A recovery transfer names a fleet but has its own device rules; see
    /// [`Envelope::recovery_transfer`](crate::Envelope::recovery_transfer).
    pub fn is_fleet(&self) -> bool {
        match &self.body {
            Body::AgentSecret(body) => body.version == 4,
            Body::LocalProgram(body) => body.version == 2,
            Body::FlowCredential(body) => body.version == 2,
            Body::FlowConnection(body) => body.version == 2,
            Body::FlowSecret(_) | Body::VaultAccess(_) | Body::RecoveryTransfer(_) => false,
        }
    }

    pub(crate) fn kind(&self) -> Kind {
        self.origin().kind
    }

    #[doc(hidden)]
    pub fn relation(&self, other: &Self) -> Relation {
        let (a, b) = (self.origin(), other.origin());
        Relation {
            kind: a.kind == b.kind,
            vault: a.member_id == b.member_id,
            asking_computer: a.asking_member_id == b.asking_member_id,
            asker: a.asker == b.asker,
            mode: self.is_fleet() == other.is_fleet(),
        }
    }

    fn origin(&self) -> Origin<'_> {
        let (kind, member_id, asking, asker) = match &self.body {
            Body::AgentSecret(body) => (
                Kind::AgentSecret,
                &body.member_id,
                &body.asking_member_id,
                Asker::Agent(body.agent_id.as_deref()),
            ),
            Body::LocalProgram(body) => (
                Kind::LocalProgram,
                &body.member_id,
                &body.asking_member_id,
                Asker::Agent(body.agent_id.as_deref()),
            ),
            Body::FlowSecret(body) => (
                Kind::Automation,
                &body.member_id,
                &body.asking_member_id,
                Asker::Flow(&body.flow),
            ),
            Body::FlowCredential(body) => (
                Kind::Automation,
                &body.member_id,
                &None,
                Asker::Flow(&body.flow),
            ),
            Body::FlowConnection(body) => (
                Kind::Automation,
                &body.member_id,
                &None,
                Asker::Flow(&body.flow),
            ),
            Body::VaultAccess(body) => {
                return Origin {
                    kind: Kind::VaultAccess,
                    member_id: body.computer.as_deref(),
                    asking_member_id: None,
                    asker: Asker::Program(&body.principal),
                }
            }
            Body::RecoveryTransfer(body) => {
                return Origin {
                    kind: Kind::RecoveryTransfer,
                    member_id: Some(&body.sender.computer),
                    asking_member_id: Some(&body.receiver.computer),
                    asker: Asker::Machine(&body.receiver.machine_id),
                }
            }
        };
        Origin {
            kind,
            member_id: Some(member_id),
            asking_member_id: asking.as_deref(),
            asker,
        }
    }
}

pub(crate) fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn decode_base64(encoded: &str) -> Result<Vec<u8>, StatementError> {
    URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| StatementError::Encoding)
}

pub(crate) fn safe_numbers(value: &Value) -> bool {
    match value {
        Value::Number(n) => n.as_u64().is_some_and(|n| n <= MAX_SAFE_INTEGER),
        Value::Array(a) => a.iter().all(safe_numbers),
        Value::Object(o) => o.values().all(safe_numbers),
        _ => true,
    }
}

fn read(bytes: Vec<u8>) -> Result<Retained, StatementError> {
    let value: Value = serde_json::from_slice(&bytes).map_err(|_| StatementError::Encoding)?;
    if !safe_numbers(&value) {
        return Err(StatementError::Number);
    }
    // One JSON value has many spellings but one canonical form. Comparing with
    // it also finds a repeated key, of which the parser keeps only the last.
    if serde_jcs::to_vec(&value).map_err(|_| StatementError::NotCanonical)? != bytes {
        return Err(StatementError::NotCanonical);
    }
    let v = value
        .get("v")
        .and_then(Value::as_str)
        .ok_or_else(|| malformed(&value))?;
    let version = Version::parse(v).ok_or(StatementError::UnknownVersion)?;
    let (body, broken) = match version {
        Version::Use(_) | Version::Local(_) => secret_use::read(version, &value)?,
        Version::Flow(_) | Version::Credential(_) | Version::Connection(_) => {
            flow::read(version, &value)?
        }
        Version::Access => (Body::VaultAccess(vault_access::read(&value)?), None),
        Version::RecoveryTransfer => (
            Body::RecoveryTransfer(recovery_transfer::read(&value)?),
            None,
        ),
    };
    Ok(Retained {
        statement: Statement { bytes, body },
        broken,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_digest_is_over_the_kept_bytes() {
        // Decoding admits only canonical bytes, for which writing the JSON again
        // changes nothing. Other bytes show that the digest doesn't depend on it.
        let text = r#"{"expires_at_ms":3600000,"grants":[{"operation":"read","selector":"signing:garden","selector_kind":"exact"}],"issued_at_ms":0,"kind":"grant","op_sha256":"X","principal":"enrolled:garden","request_id":"X","v":"ck-vault-access-statement/v1"}"#
            .replace('X', &"ab".repeat(32));
        let mut statement = Statement::decode(text.clone().into_bytes()).unwrap();
        statement.bytes.push(b'\n');
        assert_eq!(statement.bytes(), format!("{text}\n").as_bytes());
        assert_eq!(statement.sha256(), sha256(format!("{text}\n").as_bytes()));
        assert_ne!(statement.sha256(), sha256(text.as_bytes()));
    }
}
