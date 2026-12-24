use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{lowercase_hex, secret_use::canonical, Refusal};

const LIFETIME_MS: u64 = 600_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VaultRecoveryPasskey {
    pub statement_b64url: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Filing {
    #[serde(rename = "kind")]
    _kind: String,
    vault_recovery_passkey: VaultRecoveryPasskey,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Statement {
    v: String,
    request_id: String,
    computer: String,
    recovery_key_id: String,
    rp_id: String,
    prf_input_b64url: String,
    kem: String,
    kem_public_b64url: String,
    issued_at_ms: u64,
    expires_at_ms: u64,
}

fn invalid(field: &str) -> Refusal {
    Refusal::invalid(format!("invalid vault_recovery_passkey {field}"))
}

fn is_encoded_length(value: &str, length: usize) -> bool {
    value.len() == (length * 8).div_ceil(6)
        && URL_SAFE_NO_PAD
            .decode(value)
            .is_ok_and(|bytes| bytes.len() == length)
}

impl Statement {
    fn computer_id(&self) -> Result<&str, Refusal> {
        self.computer
            .strip_prefix("fed-computer:")
            .filter(|id| lowercase_hex(id, 32))
            .ok_or_else(|| invalid("computer"))
    }

    fn validate(&self) -> Result<(), Refusal> {
        if self.v != "ck-vault-recovery-passkey-statement/v1" {
            return Err(invalid("statement version"));
        }
        if !lowercase_hex(&self.request_id, 32) {
            return Err(invalid("request_id"));
        }
        self.computer_id()?;
        if !lowercase_hex(&self.recovery_key_id, 32) {
            return Err(invalid("recovery_key_id"));
        }
        if self.rp_id != "recovery.cortexkit.io" {
            return Err(invalid("rp_id"));
        }
        if !is_encoded_length(&self.prf_input_b64url, 32) {
            return Err(invalid("prf_input_b64url"));
        }
        if self.kem != "ML-KEM-768" {
            return Err(invalid("kem"));
        }
        if !is_encoded_length(&self.kem_public_b64url, 1_184) {
            return Err(invalid("kem_public_b64url"));
        }
        if self.expires_at_ms.checked_sub(self.issued_at_ms) != Some(LIFETIME_MS) {
            return Err(invalid("statement lifetime"));
        }
        Ok(())
    }
}

impl VaultRecoveryPasskey {
    fn statement(&self) -> Result<(Statement, Vec<u8>), Refusal> {
        let (statement, bytes): (Statement, _) =
            canonical(&self.statement_b64url).map_err(|_| invalid("statement_b64url"))?;
        statement.validate()?;
        Ok((statement, bytes))
    }

    /// The computer whose vault the file can restore, as a fleet member
    /// (`fed-computer:` and its fingerprint).
    pub fn member_id(&self) -> Result<String, Refusal> {
        Ok(self.statement()?.0.computer)
    }

    /// The card's sentence. The statement carries no name for the computer, so
    /// without one it shows the start of the fingerprint.
    pub fn prompt(&self, computer_name: Option<&str>) -> Result<String, Refusal> {
        let (statement, _) = self.statement()?;
        let computer = match computer_name {
            Some(name) => name.to_owned(),
            None => format!("computer {}", &statement.computer_id()?[..8]),
        };
        Ok(format!(
            "For {computer}. Your device makes a passkey file that can restore this computer's vault."
        ))
    }

    pub fn deadline_and_digest(&self) -> Result<(i64, String), Refusal> {
        let (statement, bytes) = self.statement()?;
        // The canonical decoder only accepts nonnegative safe JSON integers.
        Ok((
            statement.expires_at_ms as i64,
            format!("{:x}", Sha256::digest(bytes)),
        ))
    }
}

pub(super) fn normalize(body: Value) -> Result<Value, Refusal> {
    let Filing {
        vault_recovery_passkey,
        ..
    } = serde_json::from_value(body).map_err(|_| invalid("filing fields"))?;
    let prompt = vault_recovery_passkey.prompt(None)?;
    Ok(json!({
        "kind": "vault_recovery_passkey", "vault_recovery_passkey": vault_recovery_passkey,
        "title": "Make a recovery passkey file",
        "prompt": prompt,
        "options": [{"id":"allow", "label":"Allow", "effect":"grant"}, {"id":"decline", "label":"Decline", "effect":"decline"}],
        "default":"decline", "on_expiry":"deny", "urgency":"normal", "material_damage":false,
        "late_execution":"notify_only", "scope":{}, "target":{"kind":"vault_recovery_passkey", "label":"Recovery passkey"}
    }))
}
