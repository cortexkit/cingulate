//! The statement that gives a program access to the vault itself.

use serde::Deserialize;
use serde_json::Value;

use crate::{
    common::{computer, lowercase_hex, members, present},
    secret_use::word,
    StatementError,
};

/// The vault gives every request for access one hour.
const LIFETIME_MS: u64 = 3_600_000;

/// A program asks for access to the vault (`ck-vault-access-statement/v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct VaultAccess {
    /// 64 lowercase hex characters, not a ULID.
    pub request_id: String,
    /// The vault's computer; `None` when the vault doesn't know its own name,
    /// and then the page shows no computer.
    pub computer: Option<String>,
    /// Digest of the change the vault will make; not meant for people.
    pub op_sha256: String,
    /// Who gets the access: `enrolled:<name>` or `reserved:<module>`. The card's
    /// requester is somebody else, the vault. A reserved name may contain any
    /// character, so make control, direction and zero-width ones visible.
    pub principal: String,
    pub change: AccessChange,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

/// What the vault does after the approval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccessChange {
    /// A new program is admitted, with 0 to 4 grants.
    Enroll {
        /// The name the program asked for.
        proposed_name: String,
        /// The name it gets.
        final_name: String,
        /// A label for people, chosen by the program. It has no control, direction
        /// or line-break characters, but some characters that take no space, such as
        /// U+2060, can be in it. Make those visible, as in every other name.
        display_name: Option<String>,
        grants: Vec<AccessGrant>,
    },
    /// A known program gets one more grant.
    Grant(AccessGrant),
}

/// One thing the program may do.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AccessGrant {
    pub selector: Selector,
    pub operation: Operation,
}

/// Which entries of the vault a grant reaches. An exact id may contain any
/// character: make control, direction and zero-width ones visible.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selector {
    /// The one entry with this id.
    Exact(String),
    /// Every entry of this category.
    Category(String),
}

/// What a grant allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    /// Read the entry's value.
    Read,
    /// See that the entry exists.
    List,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Members {
    #[serde(rename = "v")]
    _v: String,
    request_id: String,
    op_sha256: String,
    kind: ChangeKind,
    principal: String,
    #[serde(default, deserialize_with = "present")]
    computer: Option<String>,
    #[serde(default, deserialize_with = "present")]
    proposed_name: Option<String>,
    #[serde(default, deserialize_with = "present")]
    final_name: Option<String>,
    #[serde(default, deserialize_with = "present")]
    display_name: Option<String>,
    grants: Vec<Grant>,
    issued_at_ms: u64,
    expires_at_ms: u64,
}

enum ChangeKind {
    Enroll,
    Grant,
}
word!(ChangeKind { "enroll" => Enroll, "grant" => Grant });

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    selector_kind: SelectorKind,
    selector: String,
    operation: Operation,
}

enum SelectorKind {
    Exact,
    Category,
}
word!(SelectorKind { "exact" => Exact, "category" => Category });

word!(Operation { "read" => Read, "list" => List });

fn name(value: &str) -> bool {
    let bytes = value.as_bytes();
    (2..=32).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// A label without characters that hide or reorder text on a page: controls,
/// separators, direction marks and zero-width characters.
fn display_name(value: &str) -> bool {
    (1..=40).contains(&value.chars().count())
        && value == value.trim()
        && !value.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{061c}'
                        | '\u{200b}'..='\u{200f}'
                        | '\u{2028}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{feff}'
                )
        })
}

pub(crate) fn read(value: &Value) -> Result<VaultAccess, StatementError> {
    let invalid = |problem| Err(StatementError::VaultAccess(problem));
    let statement: Members = members(value)?;
    for (member, digest) in [
        ("request_id", &statement.request_id),
        ("op_sha256", &statement.op_sha256),
    ] {
        if !lowercase_hex(digest, 64) {
            return invalid(member);
        }
    }
    if statement
        .computer
        .as_deref()
        .is_some_and(|id| !computer(id))
    {
        return invalid("computer");
    }
    if statement.expires_at_ms.checked_sub(statement.issued_at_ms) != Some(LIFETIME_MS) {
        return invalid("statement lifetime");
    }
    let principal = statement.principal.split_once(':');
    if !match principal {
        Some(("enrolled", id)) => name(id),
        Some(("reserved", id)) => !id.is_empty() && !id.contains('|'),
        _ => false,
    } {
        return invalid("principal");
    }
    let enrollment = match statement.kind {
        ChangeKind::Enroll => {
            let Some(proposed_name) = statement.proposed_name.filter(|value| name(value)) else {
                return invalid("proposed_name");
            };
            let Some(final_name) = statement
                .final_name
                .filter(|value| name(value) && principal == Some(("enrolled", value)))
            else {
                return invalid("final_name must match the enrolled principal");
            };
            if statement
                .display_name
                .as_deref()
                .is_some_and(|value| !display_name(value))
            {
                return invalid("display_name");
            }
            if statement.grants.len() > 4 {
                return invalid("enrollment grants count");
            }
            Some((proposed_name, final_name, statement.display_name))
        }
        ChangeKind::Grant => {
            if statement.proposed_name.is_some()
                || statement.final_name.is_some()
                || statement.display_name.is_some()
            {
                return invalid("enrollment fields on a grant");
            }
            if statement.grants.len() != 1 {
                return invalid("grant count");
            }
            None
        }
    };
    let mut grants = Vec::new();
    for grant in statement.grants {
        let (readable, selector) = match grant.selector_kind {
            SelectorKind::Category => (name(&grant.selector), Selector::Category(grant.selector)),
            // The vault itself keeps some ids for some programs and refuses such
            // a request before there is a card. Its list isn't repeated here, or
            // an app would call a correct card broken once the vault changes it.
            SelectorKind::Exact => (!grant.selector.is_empty(), Selector::Exact(grant.selector)),
        };
        if !readable {
            return invalid("grant selector");
        }
        grants.push(AccessGrant {
            selector,
            operation: grant.operation,
        });
    }
    let change = match enrollment {
        Some((proposed_name, final_name, display_name)) => AccessChange::Enroll {
            proposed_name,
            final_name,
            display_name,
            grants,
        },
        None => AccessChange::Grant(grants.remove(0)),
    };
    Ok(VaultAccess {
        request_id: statement.request_id,
        computer: statement.computer,
        op_sha256: statement.op_sha256,
        principal: statement.principal,
        change,
        issued_at_ms: statement.issued_at_ms,
        expires_at_ms: statement.expires_at_ms,
    })
}
