use cingulate_statements::{Body, Statement, StatementError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::Refusal;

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

fn invalid(field: &str) -> Refusal {
    Refusal::invalid(format!("invalid vault_access {field}"))
}

impl VaultAccess {
    pub fn deadline_and_digest(&self) -> Result<(i64, String), Refusal> {
        let statement = match Statement::decode_b64url(&self.statement_b64url) {
            Ok(statement) if matches!(statement.body(), Body::VaultAccess(_)) => statement,
            // Another version, or the statement of another kind of card.
            Ok(_) | Err(StatementError::UnknownVersion) => {
                return Err(invalid("statement version"))
            }
            Err(StatementError::VaultAccess(problem)) => return Err(invalid(problem)),
            Err(_) => return Err(invalid("statement_b64url")),
        };
        // A statement holds only whole numbers up to 2^53 - 1.
        Ok((statement.expires_at_ms() as i64, statement.sha256()))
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
