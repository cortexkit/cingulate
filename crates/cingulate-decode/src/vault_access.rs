use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{lowercase_hex, secret_use::canonical, Refusal};

const LIFETIME_MS: u64 = 3_600_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VaultAccess {
    pub statement_b64url: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Filing {
    #[serde(rename = "kind")]
    _kind: String,
    vault_access: VaultAccess,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Statement {
    v: String,
    request_id: String,
    op_sha256: String,
    kind: Kind,
    principal: String,
    #[serde(default, deserialize_with = "present_string")]
    computer: Option<String>,
    #[serde(default, deserialize_with = "present_string")]
    proposed_name: Option<String>,
    #[serde(default, deserialize_with = "present_string")]
    final_name: Option<String>,
    #[serde(default, deserialize_with = "present_string")]
    display_name: Option<String>,
    grants: Vec<Grant>,
    issued_at_ms: u64,
    expires_at_ms: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Enroll,
    Grant,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    selector_kind: SelectorKind,
    selector: String,
    operation: Operation,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum SelectorKind {
    Exact,
    Category,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Operation {
    Read,
    List,
}

fn present_string<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

fn invalid(field: &str) -> Refusal {
    Refusal::invalid(format!("invalid vault_access {field}"))
}

fn name(value: &str) -> bool {
    let bytes = value.as_bytes();
    (2..=32).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn display_name(value: &str) -> bool {
    (1..=40).contains(&value.chars().count())
        && value == value.trim()
        && !value.chars().any(|c| {
            c.is_control()
                || matches!(c,
                    '\u{2028}' | '\u{2029}' | '\u{061c}' | '\u{200e}' | '\u{200f}'
                    | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                    | '\u{200b}'..='\u{200d}' | '\u{feff}')
        })
}

fn exact_selector(selector: &str, principal: &str, operation: &Operation) -> bool {
    // The vault reserves these namespaces across all key generations. It
    // allows read, not list, and only for the principals below.
    const BUS_SIGNING: &[&str] = &[
        "signing:bus-leaf:",
        "signing:bus-hub-operator:",
        "signing:bus-hub-account:",
        "signing:bus-hub-tls:",
        "signing:bus-federation-account:",
    ];
    if selector.is_empty()
        || selector.starts_with("opaque:github-app-webhook:")
        || (selector.starts_with("kem:secret-deposit:") && !selector.contains('|'))
    {
        return false;
    }
    let read = *operation == Operation::Read;
    if BUS_SIGNING
        .iter()
        .any(|prefix| selector.starts_with(prefix))
    {
        return read && principal == "reserved:ckbus";
    }
    if selector.starts_with("signing:fleet-record:") {
        return read && matches!(principal, "reserved:callosum" | "reserved:entorhinal");
    }
    if [
        "kem:vault-transfer:",
        "kem:fleet-epoch-wrap:",
        "kem:bus-seal:",
    ]
    .iter()
    .any(|prefix| selector.starts_with(prefix))
    {
        return read && principal == "reserved:callosum";
    }
    true
}

impl Statement {
    fn validate(&self) -> Result<(), Refusal> {
        if self.v != "ck-vault-access-statement/v1" {
            return Err(invalid("statement version"));
        }
        for (field, digest) in [
            ("request_id", &self.request_id),
            ("op_sha256", &self.op_sha256),
        ] {
            if !lowercase_hex(digest, 64) {
                return Err(invalid(field));
            }
        }
        if self.computer.as_deref().is_some_and(|computer| {
            !computer
                .strip_prefix("fed-computer:")
                .is_some_and(|id| lowercase_hex(id, 32))
        }) {
            return Err(invalid("computer"));
        }
        if self.expires_at_ms.checked_sub(self.issued_at_ms) != Some(LIFETIME_MS) {
            return Err(invalid("statement lifetime"));
        }
        let principal = self.principal.split_once(':');
        if !match principal {
            Some(("enrolled", id)) => name(id),
            Some(("reserved", id)) => !id.is_empty() && !id.contains('|'),
            _ => false,
        } {
            return Err(invalid("principal"));
        }
        match self.kind {
            Kind::Enroll => {
                if !self.proposed_name.as_deref().is_some_and(name) {
                    return Err(invalid("proposed_name"));
                }
                let final_name = self.final_name.as_deref().filter(|value| name(value));
                if final_name.is_none() || principal != final_name.map(|id| ("enrolled", id)) {
                    return Err(invalid("final_name must match the enrolled principal"));
                }
                if self
                    .display_name
                    .as_deref()
                    .is_some_and(|value| !display_name(value))
                {
                    return Err(invalid("display_name"));
                }
                if self.grants.len() > 4 {
                    return Err(invalid("enrollment grants count"));
                }
            }
            Kind::Grant => {
                if self.proposed_name.is_some()
                    || self.final_name.is_some()
                    || self.display_name.is_some()
                {
                    return Err(invalid("enrollment fields on a grant"));
                }
                if self.grants.len() != 1 {
                    return Err(invalid("grant count"));
                }
            }
        }
        for grant in &self.grants {
            if !match grant.selector_kind {
                SelectorKind::Category => name(&grant.selector),
                SelectorKind::Exact => {
                    exact_selector(&grant.selector, &self.principal, &grant.operation)
                }
            } {
                return Err(invalid("grant selector"));
            }
        }
        Ok(())
    }
}

impl VaultAccess {
    pub fn deadline_and_digest(&self) -> Result<(i64, String), Refusal> {
        let (statement, bytes): (Statement, _) =
            canonical(&self.statement_b64url).map_err(|_| invalid("statement_b64url"))?;
        statement.validate()?;
        // The canonical decoder only accepts nonnegative safe JSON integers.
        Ok((
            statement.expires_at_ms as i64,
            format!("{:x}", Sha256::digest(bytes)),
        ))
    }
}

pub(super) fn normalize(body: Value) -> Result<Value, Refusal> {
    let Filing { vault_access, .. } =
        serde_json::from_value(body).map_err(|_| invalid("filing fields"))?;
    Ok(json!({
        "kind": "vault_access", "vault_access": vault_access,
        "title": "Vault access approval", "prompt": "Review the vault's requested access.",
        "options": [{"id":"allow", "label":"Allow", "effect":"grant"}, {"id":"decline", "label":"Decline", "effect":"decline"}],
        "default":"decline", "on_expiry":"deny", "urgency":"normal", "material_damage":false,
        "late_execution":"notify_only", "scope":{}, "target":{"kind":"vault_access", "label":"Vault access"}
    }))
}
