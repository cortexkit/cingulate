//! What several statement families share.

use cingulate_grant::{
    rule_text,
    secret_use::{self as rules, StatementRule},
};
use serde::{Deserialize, Deserializer};
use serde_json::Value;

use crate::StatementError;

pub(crate) const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// How long an approval lasts.
///
/// Offer the person exactly the durations of the statement's `durations` field,
/// in that order. Never keep a list in the app: vaults differ in what they offer
/// for the same kind of statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Duration {
    /// One use, within ten minutes.
    Once,
    Hour,
    /// 24 hours, whatever the word suggests.
    Session,
    /// Until someone revokes it.
    Permanent,
    /// As long as this version of the automation is installed.
    Version,
}

impl Duration {
    /// The word that statements and envelopes use.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Once => "once",
            Self::Hour => "hour",
            Self::Session => "session",
            Self::Permanent => "permanent",
            Self::Version => "version",
        }
    }

    pub(crate) fn parse(value: &str) -> Option<Self> {
        [
            Self::Once,
            Self::Hour,
            Self::Session,
            Self::Permanent,
            Self::Version,
        ]
        .into_iter()
        .find(|duration| duration.as_str() == value)
    }
}

/// Who may use the secret after the approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Coverage {
    /// Only the asking scope.
    Scope,
    /// The asking Fonso and all of its workers.
    AgentAndWorkers,
    /// Only a card stored under older rules can carry this. `Statement::decode`
    /// and `StatementSet` refuse it.
    #[doc(hidden)]
    Unknown,
}

impl Coverage {
    pub(crate) fn parse(value: &str) -> Self {
        match value {
            "scope" => Self::Scope,
            "agent_and_workers" => Self::AgentAndWorkers,
            _ => Self::Unknown,
        }
    }
}

/// The session or worker that asked.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Scope {
    /// The program that runs the scope, such as `reserved:prefrontal`.
    pub owner: String,
    /// `head` for the Fonso itself, `worker` for one of its workers. Never show another
    /// word as the Fonso: say that a program asks. A request to run a program with a
    /// saved password has only these two.
    pub kind: String,
    /// The program's own name for the scope; not meant for people.
    #[serde(rename = "ref")]
    pub reference: String,
    pub epoch: u64,
}

/// A saved secret. The vault never puts its value into a statement.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Secret {
    /// The name the person gave the secret, exactly as the vault wrote it: make
    /// control, direction and zero-width characters visible before drawing it.
    pub name: String,
    /// `agent_api_key`, `site_login` or `local_program`. The first two versions
    /// of a statement don't guarantee that it matches the destination, so word a
    /// page after [`Destination`], not after this.
    pub kind: String,
    /// Changes when the secret is replaced.
    pub incarnation: String,
}

/// Where a secret may be used. A page must show all of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Destination {
    ApiKey {
        /// At least one, in the vault's order. A host may start with `*.`, which
        /// stands for exactly one more label.
        rules: Vec<Rule>,
        /// Where the key goes in a request: `authorization_bearer`,
        /// `authorization_basic:<user>`, `header:<name>`, `query:<name>` or
        /// `json_pointer:<pointer>`.
        location: String,
        /// The HTTP methods an automation may use; `None` for a Fonso, whose
        /// statement doesn't limit them.
        methods: Option<Vec<String>>,
        /// The statement names one host directly instead of a list of rules.
        flat: bool,
    },
    Login {
        /// At least one HTTPS origin, in the vault's order.
        origins: Vec<String>,
    },
}

/// One host of an API key, its port, and the path below which the key may be
/// used. Show it with [`Rule::text`], so that nothing of it is left out.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Rule {
    /// A name or an IP address; an IPv6 address stands here without brackets.
    pub host: String,
    /// Empty when the key may be used for every path.
    pub path_prefix: String,
    /// `None` means 443. A page must show any other port: the person allows this
    /// port only, and another program may answer on it than on the usual one.
    pub port: Option<u16>,
}

impl Rule {
    /// The rule as permission cards write it: `<host>[:<port>]<path_prefix>`, with
    /// an IPv6 address in brackets.
    pub fn text(&self) -> String {
        rule_text(&self.host, self.port, &self.path_prefix)
    }
}

impl From<StatementRule> for Rule {
    fn from(rule: StatementRule) -> Self {
        Self {
            host: rule.host,
            path_prefix: rule.path_prefix,
            port: rule.port,
        }
    }
}

/// `use` as the statement writes it. The four ways have different rules (a list
/// of one origin is malformed, one `origin` is not), so they are kept apart until
/// those are checked.
pub(crate) enum WrittenUse {
    Host {
        rule: StatementRule,
        location: String,
        methods: Option<Vec<String>>,
    },
    Rules {
        rules: Vec<StatementRule>,
        location: String,
        methods: Option<Vec<String>>,
    },
    Origin(String),
    Origins(Vec<String>),
}

impl WrittenUse {
    /// Written as versions 1 and 2 do: one host or one origin.
    pub(crate) fn is_flat(&self) -> bool {
        matches!(self, Self::Host { .. } | Self::Origin(_))
    }

    pub(crate) fn fits_kind(&self, kind: &str) -> bool {
        match self {
            Self::Host { .. } | Self::Rules { .. } => kind == "agent_api_key",
            Self::Origin(_) | Self::Origins(_) => kind == "site_login",
        }
    }

    pub(crate) fn check_methods(&self) -> Result<(), StatementError> {
        match self {
            Self::Host {
                methods: Some(methods),
                ..
            }
            | Self::Rules {
                methods: Some(methods),
                ..
            } => rules::methods(methods).map_err(StatementError::Methods),
            _ => Ok(()),
        }
    }

    /// Host, prefix, port, location and origin rules, which grant cards share.
    pub(crate) fn check(&self) -> Result<(), StatementError> {
        match self {
            Self::Host { rule, location, .. } => rules::flat_api_key(rule, location),
            Self::Rules {
                rules: list,
                location,
                ..
            } => rules::extended_api_key(list, location),
            Self::Origin(origin) => rules::origin(origin),
            Self::Origins(origins) => rules::origins(origins),
        }
        .map_err(|refusal| StatementError::Destination(refusal.message))
    }
}

impl From<WrittenUse> for Destination {
    fn from(written: WrittenUse) -> Self {
        let flat = written.is_flat();
        match written {
            WrittenUse::Host {
                rule,
                location,
                methods,
            } => Self::ApiKey {
                rules: vec![rule.into()],
                location,
                methods,
                flat,
            },
            WrittenUse::Rules {
                rules,
                location,
                methods,
            } => Self::ApiKey {
                rules: rules.into_iter().map(Rule::from).collect(),
                location,
                methods,
                flat,
            },
            WrittenUse::Origin(origin) => Self::Login {
                origins: vec![origin],
            },
            WrittenUse::Origins(origins) => Self::Login { origins },
        }
    }
}

/// Accepts a key that is either absent (`None`) or present with a value. A
/// present `null` is refused, so "the key is there" and "the key is missing" can
/// never be confused: a v1 statement must not carry `asking_member_id` at all.
pub(crate) fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

/// Read the members of a statement.
pub(crate) fn members<'de, T: Deserialize<'de>>(value: &'de Value) -> Result<T, StatementError> {
    T::deserialize(value).map_err(|_| malformed(value))
}

/// The error for members that can't be read. A malformed rule gets its own, since
/// it is the one place where the vault's lists are nested.
pub(crate) fn malformed(value: &Value) -> StatementError {
    rules::shape_error(value).map_or(StatementError::Members, StatementError::Rules)
}

pub(crate) fn lowercase_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn ulid(value: &str) -> bool {
    value.len() == 26
        && value.as_bytes()[0] <= b'7'
        && value
            .bytes()
            .all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b))
}

/// A computer as Connected Devices names it.
pub(crate) fn computer(value: &str) -> bool {
    value
        .strip_prefix("fed-computer:")
        .is_some_and(|id| lowercase_hex(id, 32))
}

/// A forwarded request names the computer that asked, while `member_id` still
/// names the vault that serves it. A vault never forwards to itself.
///
/// Whether that computer is this one is deliberately not checked: the vault
/// takes the name from the paired connection the request arrived on, never from
/// the request, and grants only a statement whose digest it stored.
pub(crate) fn asking_computer(asking: &str, member_id: &str) -> bool {
    computer(asking) && asking != member_id
}

/// Whether a use or flow statement of version 1 to 3 carries the asking
/// computer exactly when it must: never in version 1, always in version 2 (which
/// exists only for forwarded requests), and in version 3 for a forwarded one.
pub(crate) fn asking_fits(version: u8, asking: Option<&str>, member_id: &str) -> bool {
    match (version, asking) {
        (1 | 3, None) => true,
        (2 | 3, Some(asking)) => asking_computer(asking, member_id),
        _ => false,
    }
}
