use std::fmt;

/// Why a statement can't be read. No variant carries anything from the
/// statement, so an error may be logged; the texts are for logs, not for people.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StatementError {
    /// Not unpadded base64url, or not JSON.
    Encoding,
    /// A number is not a whole number from 0 to 2^53 − 1.
    Number,
    /// The bytes are not the canonical (RFC 8785) form of their JSON.
    NotCanonical,
    /// `v` names a statement that this version of the crate doesn't know. The
    /// statement may be fine: tell the person to answer it on another device.
    UnknownVersion,
    /// A member is unknown, missing or of the wrong type.
    Members,
    /// `use.rules` is not a list of `{host, path_prefix}` objects with an optional
    /// `port`, or the port beside a single host is not a port number.
    Rules(&'static str),
    /// The members don't fit this version of the statement: one is missing or
    /// must be absent, or two contradict each other.
    Form,
    /// The request id doesn't have the form of one.
    RequestId,
    /// The coverage is not one that the vault offers.
    Coverage,
    /// The offered durations are empty, unknown or not allowed in this version.
    Durations,
    /// The automation's identity is malformed.
    Flow,
    /// The HTTP methods of an automation's key are malformed.
    Methods(&'static str),
    /// The places where the secret may be used are malformed.
    Destination(&'static str),
    /// A program-input member is missing, extra or malformed.
    ProgramMember(&'static str),
    /// A program-input path is empty or longer than 1,024 bytes.
    ProgramPathLength(&'static str),
    /// A program-input path is not absolute.
    ProgramPathAbsolute(&'static str),
    /// A program-input path contains a `.` or `..` component.
    ProgramPathDotPart(&'static str),
    /// The resolved file is spelled the same as the command path.
    ProgramFileSamePath,
    /// The program checksum is not 64 lowercase hex digits.
    ProgramSha256,
    /// The program has more than 64 arguments.
    ProgramArgCount,
    /// The program's arguments total more than 2,048 bytes.
    ProgramArgBytes,
    /// A program-input path or argument cannot be shown as written.
    ProgramHidden(&'static str),
    /// A member of a vault access statement breaks its grammar.
    VaultAccess(&'static str),
    /// A member of a recovery transfer statement breaks its grammar.
    RecoveryTransfer(&'static str),
}

impl StatementError {
    /// A stable name for logs and recorded samples, such as `unknown_version`.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Encoding => "encoding",
            Self::Number => "number",
            Self::NotCanonical => "not_canonical",
            Self::UnknownVersion => "unknown_version",
            Self::Members => "members",
            Self::Rules(_) => "rules",
            Self::Form => "form",
            Self::RequestId => "request_id",
            Self::Coverage => "coverage",
            Self::Durations => "durations",
            Self::Flow => "flow",
            Self::Methods(_) => "methods",
            Self::Destination(_) => "destination",
            Self::ProgramMember(_) => "program_member",
            Self::ProgramPathLength(_) => "program_path_length",
            Self::ProgramPathAbsolute(_) => "program_path_absolute",
            Self::ProgramPathDotPart(_) => "program_path_dot_part",
            Self::ProgramFileSamePath => "program_file_same_path",
            Self::ProgramSha256 => "program_sha256",
            Self::ProgramArgCount => "program_arg_count",
            Self::ProgramArgBytes => "program_arg_bytes",
            Self::ProgramHidden(_) => "program_hidden",
            Self::VaultAccess(_) => "vault_access",
            Self::RecoveryTransfer(_) => "recovery_transfer",
        }
    }
}

impl fmt::Display for StatementError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Encoding => "the statement is not unpadded base64url of JSON",
            Self::Number => "a number in the statement is not a whole number from 0 to 2^53 - 1",
            Self::NotCanonical => "the statement's bytes must equal their canonical JSON encoding",
            Self::UnknownVersion => "the statement's version is unknown",
            Self::Members => "a member of the statement is unknown, missing or of the wrong type",
            Self::Form => "the statement's members do not fit its version",
            Self::RequestId => "the statement's request id is malformed",
            Self::Coverage => "the statement's coverage is unknown",
            Self::Durations => "the statement's durations are not allowed",
            Self::Flow => "the statement's flow identity is malformed",
            Self::ProgramMember(member) => return write!(formatter, "invalid {member}"),
            Self::ProgramPathLength(member) => {
                return write!(formatter, "{member} must be 1 to 1024 bytes")
            }
            Self::ProgramPathAbsolute(member) => {
                return write!(formatter, "{member} must be absolute")
            }
            Self::ProgramPathDotPart(member) => {
                return write!(formatter, "{member} must not contain . or .. parts")
            }
            Self::ProgramFileSamePath => "run.file must differ from run.path",
            Self::ProgramSha256 => "run.sha256 must be 64 lowercase hex digits",
            Self::ProgramArgCount => "run.args must have at most 64 arguments",
            Self::ProgramArgBytes => "run.args must total at most 2048 bytes",
            Self::ProgramHidden(member) => {
                return write!(formatter, "{member} contains an invisible character")
            }
            Self::VaultAccess(problem) => {
                return write!(formatter, "invalid vault access statement: {problem}")
            }
            Self::RecoveryTransfer(member) => {
                return write!(
                    formatter,
                    "invalid recovery transfer statement member: {member}"
                )
            }
            Self::Rules(problem) | Self::Methods(problem) | Self::Destination(problem) => problem,
        })
    }
}

impl std::error::Error for StatementError {}

/// Why the statements of one card can't be read together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SetError {
    /// Position of the entry that broke a rule; `None` when the number of
    /// entries itself is wrong.
    pub index: Option<usize>,
    pub error: SetProblem,
}

/// The rule that a [`SetError`] reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SetProblem {
    /// A card has 1 to 16 statements.
    Count,
    /// The statement itself can't be read.
    Statement(StatementError),
    /// The entry's request id is not the statement's own.
    RequestId,
    /// An earlier entry has the same request id.
    Repeated,
    /// Different kinds of statement never share a set. Vault access and recovery
    /// transfers are each always alone.
    Mixed,
    /// The statements come from different vaults.
    Vault,
    /// The statements were asked for from different computers.
    AskingComputer,
    /// The statements name different Fonsos or different automations.
    Asker,
    /// A fleet statement stands beside a home one.
    Mode,
}

impl SetProblem {
    /// A stable name for logs and recorded samples. A statement that can't be
    /// read gives the name of its own error.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Count => "count",
            Self::Statement(error) => error.name(),
            Self::RequestId => "entry_request_id",
            Self::Repeated => "repeated",
            Self::Mixed => "mixed",
            Self::Vault => "vault",
            Self::AskingComputer => "asking_computer",
            Self::Asker => "asker",
            Self::Mode => "mode",
        }
    }
}

impl fmt::Display for SetProblem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Statement(error) => return error.fmt(formatter),
            Self::Count => "a card has 1 to 16 statements",
            Self::RequestId => "the entry's request id is not the statement's",
            Self::Repeated => "the request id repeats an earlier entry's",
            Self::Mixed => "statements of different kinds cannot share a card",
            Self::Vault => "all statements must come from one vault",
            Self::AskingComputer => "all statements must come from one asking computer",
            Self::Asker => "all statements must name the same asker",
            Self::Mode => "fleet and home statements cannot share a card",
        })
    }
}

impl std::error::Error for SetProblem {}

impl fmt::Display for SetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.index {
            Some(index) => write!(formatter, "statement {index}: {}", self.error),
            None => self.error.fmt(formatter),
        }
    }
}

impl std::error::Error for SetError {}

/// Why an envelope can't be built or read. No variant carries envelope values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EnvelopeError {
    /// The statement needs a different kind of envelope.
    StatementKind,
    /// These statements need the other kind of [`Device`](crate::Device).
    DeviceKind,
    /// The fingerprint is not lowercase hex of the right length.
    Fingerprint,
    /// Nothing is selected, a position is repeated or lies outside the set.
    Selection,
    /// An automation gets all of its statements or none.
    Partial,
    /// A selected statement doesn't offer this duration.
    Duration,
    /// The time is outside the permitted window, or too large for a JSON number.
    IssuedAt,
    /// The envelope is longer than the vault accepts.
    TooLarge,
    /// Not unpadded base64url, or not JSON.
    Encoding,
    /// A number is not a whole number from 0 to 2^53 − 1.
    Number,
    /// The bytes are not the canonical (RFC 8785) form of their JSON.
    NotCanonical,
    /// `v` names an unknown envelope version.
    UnknownVersion,
    /// A member is unknown, missing or of the wrong type.
    Members,
    /// The decision is not `allow`.
    Decision,
    /// The request id does not match the statement.
    RequestId,
    /// The digest does not match the statement's original bytes.
    StatementDigest,
}

impl EnvelopeError {
    /// A stable name for logs and recorded samples, such as `device_kind`.
    pub fn name(&self) -> &'static str {
        match self {
            Self::StatementKind => "statement_kind",
            Self::DeviceKind => "device_kind",
            Self::Fingerprint => "fingerprint",
            Self::Selection => "selection",
            Self::Partial => "partial",
            Self::Duration => "duration",
            Self::IssuedAt => "issued_at",
            Self::TooLarge => "too_large",
            Self::Encoding => "encoding",
            Self::Number => "number",
            Self::NotCanonical => "not_canonical",
            Self::UnknownVersion => "unknown_version",
            Self::Members => "members",
            Self::Decision => "decision",
            Self::RequestId => "request_id",
            Self::StatementDigest => "statement_digest",
        }
    }
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::StatementKind => "this envelope does not approve this kind of statement",
            Self::DeviceKind => "these statements need the other kind of device fingerprint",
            Self::Fingerprint => "the device fingerprint is malformed",
            Self::Selection => "select at least one statement of the card, each once",
            Self::Partial => "an automation's envelope names all statements of its card",
            Self::Duration => "a selected statement does not offer this duration",
            Self::IssuedAt => "the issue time is outside the permitted window",
            Self::TooLarge => "the envelope is longer than 16384 bytes",
            Self::Encoding => "the envelope is not unpadded base64url of JSON",
            Self::Number => "a number in the envelope is not a whole number from 0 to 2^53 - 1",
            Self::NotCanonical => "the envelope's bytes must equal their canonical JSON encoding",
            Self::UnknownVersion => "the envelope's version is unknown",
            Self::Members => "a member of the envelope is unknown, missing or of the wrong type",
            Self::Decision => "the envelope decision must be allow",
            Self::RequestId => "the envelope request id must match the statement",
            Self::StatementDigest => "the envelope digest must match the statement's digest",
        })
    }
}

impl std::error::Error for EnvelopeError {}
