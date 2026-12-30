//! Closed vault statements and decision bindings. Signature verification belongs
//! to the vault; Cingulate records the hash of the exact envelope the phone used.

use std::collections::HashSet;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cingulate_statements::{Body, Retained, Scope, Statement, StatementError};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{lowercase_hex, Refusal};

pub(super) const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

pub(super) fn invalid() -> Refusal {
    Refusal::invalid("invalid secret approval statement or envelope").reason("statement_invalid")
}

fn invalid_envelope() -> Refusal {
    invalid().reason("envelope_invalid")
}

fn invalid_statement(index: usize, problem: &str) -> Refusal {
    Refusal::invalid(format!("secret_use.items[{index}] statement {problem}"))
        .reason("statement_invalid")
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum StatementValidation {
    Filing,
    Retained,
}

pub(super) fn ulid(value: &str) -> bool {
    value.len() == 26
        && value.as_bytes()[0] <= b'7'
        && value
            .bytes()
            .all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b))
}

fn safe_numbers(value: &Value) -> bool {
    match value {
        Value::Number(n) => n.as_u64().is_some_and(|n| n <= MAX_SAFE_INTEGER),
        Value::Array(a) => a.iter().all(safe_numbers),
        Value::Object(o) => o.values().all(safe_numbers),
        _ => true,
    }
}

pub(super) fn decode_json(encoded: &str) -> Result<(Value, Vec<u8>), Refusal> {
    let bytes = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| invalid())?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    Ok((value, bytes))
}

pub(super) fn check_canonical(value: &Value, bytes: &[u8]) -> Result<(), Refusal> {
    if serde_jcs::to_vec(value).map_err(|_| invalid())? != bytes {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn canonical<T: DeserializeOwned>(encoded: &str) -> Result<(T, Vec<u8>), Refusal> {
    let (value, bytes) = decode_json(encoded)?;
    if !safe_numbers(&value) {
        return Err(invalid());
    }
    check_canonical(&value, &bytes)?;
    let parsed = serde_json::from_value(value).map_err(|_| invalid())?;
    Ok((parsed, bytes))
}

/// Read a statement by the rules for a stored card. The caller refuses a new
/// card whose statement is `broken`, at the place where its own refusals come in
/// order. `rule_refusal` words a broken rule that the filer can be told about.
pub(super) fn read_statement(
    encoded: &str,
    invalid: fn() -> Refusal,
    rule_refusal: impl Fn(&str) -> Refusal,
) -> Result<Retained, Refusal> {
    Statement::decode_retained(encoded).map_err(|error| match error {
        StatementError::NotCanonical => {
            rule_refusal("bytes must equal their canonical JSON encoding")
        }
        StatementError::Rules(problem) => rule_refusal(problem),
        StatementError::ProgramMember(_)
        | StatementError::ProgramPathLength(_)
        | StatementError::ProgramPathAbsolute(_)
        | StatementError::ProgramPathDotPart(_)
        | StatementError::ProgramFileSamePath
        | StatementError::ProgramSha256
        | StatementError::ProgramArgCount
        | StatementError::ProgramArgBytes
        | StatementError::ProgramHidden(_) => rule_refusal(&error.to_string()),
        _ => invalid(),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SecretUseItem {
    pub request_id: String,
    pub statement_b64url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SecretUse {
    pub items: Vec<SecretUseItem>,
}

/// One statement of a `secret_use` card. Such a card asks for a saved secret or
/// for a program on one computer, and both name the Fonso that asked.
#[derive(Debug)]
pub struct UseStatement(Statement);

impl UseStatement {
    fn new(statement: Statement) -> Option<Self> {
        matches!(
            statement.body(),
            Body::AgentSecret(_) | Body::LocalProgram(_)
        )
        .then_some(Self(statement))
    }

    /// What the statement says.
    pub fn statement(&self) -> &Statement {
        &self.0
    }

    pub fn is_local(&self) -> bool {
        matches!(self.0.body(), Body::LocalProgram(_))
    }

    pub fn is_fleet(&self) -> bool {
        self.0.is_fleet()
    }

    pub fn agent_id(&self) -> Option<&str> {
        self.asker().0
    }

    pub fn scope(&self) -> &Scope {
        self.asker().1
    }

    fn asker(&self) -> (Option<&str>, &Scope) {
        match self.0.body() {
            Body::AgentSecret(body) => (body.agent_id.as_deref(), &body.scope),
            Body::LocalProgram(body) => (body.agent_id.as_deref(), &body.scope),
            _ => unreachable!("`new` admits only these two"),
        }
    }

    fn member_id(&self) -> &str {
        match self.0.body() {
            Body::AgentSecret(body) => &body.member_id,
            Body::LocalProgram(body) => &body.member_id,
            _ => unreachable!("`new` admits only these two"),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvelopeItem {
    request_id: String,
    statement_sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    v: String,
    items: Vec<EnvelopeItem>,
    decision: String,
    duration: String,
    grant_expires_at_ms: u64,
    device_fingerprint: String,
    issued_at_ms: u64,
}

impl Envelope {
    fn check_fleet_binding(&self) -> Result<(), Refusal> {
        let invalid = |message| {
            Refusal::new("elicitation_invalid_answer", message).reason("envelope_invalid")
        };
        // The vault verifies the consent key in its fleet key book. The daemon's
        // route fingerprint identifies a pairing, not the key that signed.
        if !lowercase_hex(&self.device_fingerprint, 64) {
            return Err(invalid(
                "device_fingerprint must be 64 lowercase hex characters",
            ));
        }
        let ttl = match self.duration.as_str() {
            "once" => 600_000,
            "hour" => 3_600_000,
            "session" => 86_400_000,
            _ => {
                return Err(invalid(
                    "fleet envelope duration must be once, hour or session",
                ))
            }
        };
        if self.issued_at_ms.checked_add(ttl) != Some(self.grant_expires_at_ms) {
            return Err(invalid(
                "grant_expires_at_ms must match the fleet duration from issued_at_ms",
            ));
        }
        Ok(())
    }
}

pub(super) enum EnvelopeScope<'a> {
    SecretUse(&'a [UseStatement]),
    Flow,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SecretUseAnswer {
    pub decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration: Option<String>,
    pub items: Vec<SecretUseItemDecision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub envelope_sha256: Option<String>,
    /// Present only on the signed-statement route. Legacy envelope-only answers
    /// keep their original projection and retain only envelope_sha256.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope_b64url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_b64url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SecretUseItemDecision {
    pub request_id: String,
    pub decision: String,
}

impl SecretUse {
    pub fn statements(&self) -> Result<Vec<UseStatement>, Refusal> {
        self.parse_statements(StatementValidation::Filing)
    }

    fn parse_statements(
        &self,
        validation: StatementValidation,
    ) -> Result<Vec<UseStatement>, Refusal> {
        if !(1..=16).contains(&self.items.len()) {
            return Err(invalid());
        }
        let mut seen = HashSet::new();
        let mut statements: Vec<UseStatement> = Vec::new();
        for (index, item) in self.items.iter().enumerate() {
            let refusal = |problem: &str| match validation {
                StatementValidation::Filing => invalid_statement(index, problem),
                StatementValidation::Retained => invalid(),
            };
            let Retained { statement, broken } =
                read_statement(&item.statement_b64url, invalid, refusal)?;
            let statement = UseStatement::new(statement).ok_or_else(invalid)?;
            let destination = match broken {
                Some(StatementError::Destination(problem)) => Some(problem),
                // Answerable on a stored card, but no new card may carry them.
                Some(StatementError::Coverage | StatementError::Durations)
                    if validation == StatementValidation::Retained =>
                {
                    None
                }
                Some(_) => return Err(invalid()),
                None => None,
            };
            if statement.0.request_id() != item.request_id || !seen.insert(&item.request_id) {
                return Err(invalid());
            }
            if let Some(first) = statements.first() {
                let same = first.0.relation(&statement.0);
                if !same.vault {
                    return Err(refusal("member_id must match the first statement"));
                }
                if !same.asking_computer {
                    return Err(refusal(
                        "asking_member_id must match the first statement, including when absent",
                    ));
                }
                if !same.asker || !same.kind {
                    return Err(invalid());
                }
            }
            if let (Some(problem), StatementValidation::Filing) = (destination, validation) {
                return Err(refusal(problem));
            }
            statements.push(statement);
        }
        Ok(statements)
    }

    pub fn fleet_member_id(&self) -> Result<Option<String>, Refusal> {
        let statements = self.parse_statements(StatementValidation::Retained)?;
        Ok(statements
            .iter()
            .find(|statement| statement.is_fleet())
            .map(|statement| statement.member_id().to_owned()))
    }

    /// Whether a statement also lets the Fonso press the sign-in button.
    pub(crate) fn covers_signing_in(&self) -> Result<bool, Refusal> {
        let statements = self.parse_statements(StatementValidation::Retained)?;
        Ok(statements
            .iter()
            .any(|statement| matches!(statement.0.body(), Body::AgentSecret(body) if body.sign_in)))
    }

    /// Where the program runs. All statements on a card name the same computer.
    pub fn program_input_computer(&self) -> Result<Option<String>, Refusal> {
        use cingulate_statements::LocalProgram;

        Ok(self
            .parse_statements(StatementValidation::Retained)?
            .iter()
            .find_map(|statement| match statement.0.body() {
                Body::LocalProgram(body) if matches!(body.program, LocalProgram::File { .. }) => {
                    Some(body.member_id.clone())
                }
                _ => None,
            }))
    }

    pub fn expires_at_ms(&self) -> Result<i64, Refusal> {
        Ok(self
            .statements()?
            .iter()
            .map(|s| s.0.expires_at_ms())
            .min()
            .ok_or_else(invalid)? as i64)
    }

    pub fn answer(
        &self,
        choice: &str,
        device: Option<&str>,
        encoded: Option<&str>,
    ) -> Result<SecretUseAnswer, Refusal> {
        self.answer_with_signature(choice, device, encoded, None)
    }

    pub fn answer_with_signature(
        &self,
        choice: &str,
        device: Option<&str>,
        encoded: Option<&str>,
        signature: Option<&str>,
    ) -> Result<SecretUseAnswer, Refusal> {
        // Outstanding cards may predate the filing checks; their answer rules
        // still use the exact bytes and durations that were accepted then.
        let statements = self.parse_statements(StatementValidation::Retained)?;
        let signed = signature.is_some();
        let invalid_answer = |message: &str| {
            Refusal::new("elicitation_invalid_answer", message).reason("envelope_invalid")
        };
        if signed {
            let envelope = encoded
                .ok_or_else(|| invalid_answer("signed secret-use answers require an envelope"))?;
            let envelope_bytes = URL_SAFE_NO_PAD
                .decode(envelope)
                .map_err(|_| invalid_answer("envelope_b64url must be unpadded base64url"))?;
            if envelope_bytes.len() > 16_384 {
                return Err(invalid_answer(
                    "envelope_b64url must decode to at most 16384 bytes",
                ));
            }
            let signature_bytes = URL_SAFE_NO_PAD
                .decode(signature.expect("signed route"))
                .map_err(|_| invalid_answer("signature_b64url must be unpadded base64url"))?;
            if signature_bytes.len() > 72 || !crate::grant::ecdsa_der_shape(&signature_bytes) {
                return Err(invalid_answer(
                    "signature_b64url must be a P-256 DER signature of at most 72 bytes",
                ));
            }
        }
        let result = self.answer_items(
            choice,
            device,
            encoded,
            EnvelopeScope::SecretUse(&statements),
        );
        let mut answer = match (result, signed) {
            (Ok(answer), _) => answer,
            (Err(error), true) => {
                return Err(Refusal {
                    code: "elicitation_invalid_answer",
                    ..error
                })
            }
            (Err(error), false) => return Err(error),
        };
        if signed {
            answer.envelope_b64url = encoded.map(str::to_owned);
            answer.signature_b64url = signature.map(str::to_owned);
        } else if answer
            .items
            .iter()
            .zip(&statements)
            .any(|(item, statement)| item.decision == "allow" && statement.is_fleet())
        {
            // The filing vault grants a fleet statement only after verifying the
            // device's signature over the envelope. Without one it grants
            // nothing, so storing the allow would mark the card answered for no
            // effect. Refuse it and leave the card pending.
            return Err(invalid_answer(
                "a fleet secret-use answer requires signature_b64url",
            ));
        }
        Ok(answer)
    }

    pub(super) fn answer_items(
        &self,
        choice: &str,
        device: Option<&str>,
        encoded: Option<&str>,
        scope: EnvelopeScope<'_>,
    ) -> Result<SecretUseAnswer, Refusal> {
        let (duration, allowed, hash) = match (choice, encoded) {
            ("decline", None) => (None, HashSet::new(), None),
            ("allow", Some(encoded)) => {
                let (envelope, bytes): (Envelope, _) =
                    canonical(encoded).map_err(|error| error.reason("envelope_invalid"))?;
                let flow = matches!(scope, EnvelopeScope::Flow);
                let pairing_matches = device == Some(envelope.device_fingerprint.as_str())
                    && lowercase_hex(&envelope.device_fingerprint, 32);
                if envelope.v != "ck-secret-use-envelope/v1"
                    || envelope.decision != "allow"
                    || !(1..=16).contains(&envelope.items.len())
                    || (flow
                        && (!pairing_matches
                            || envelope.items.len() != self.items.len()
                            || envelope.duration != "version"
                            || envelope.grant_expires_at_ms != 0))
                {
                    return Err(invalid_envelope());
                }
                let mut allowed = HashSet::new();
                for item in &envelope.items {
                    let index = self
                        .items
                        .iter()
                        .position(|s| s.request_id == item.request_id)
                        .ok_or_else(invalid_envelope)?;
                    let bytes = URL_SAFE_NO_PAD
                        .decode(&self.items[index].statement_b64url)
                        .map_err(|_| invalid())?;
                    if let EnvelopeScope::SecretUse(statements) = &scope {
                        let statement = &statements[index];
                        if statement.is_fleet() {
                            envelope.check_fleet_binding()?;
                        } else if !pairing_matches {
                            return Err(invalid_envelope());
                        }
                        let offered = statement.0.durations();
                        if !offered
                            .iter()
                            .any(|duration| duration.as_str() == envelope.duration)
                        {
                            return Err(invalid_envelope());
                        }
                    }
                    if !allowed.insert(item.request_id.clone())
                        || item.statement_sha256 != format!("{:x}", Sha256::digest(bytes))
                    {
                        return Err(invalid_envelope());
                    }
                }
                (
                    Some(envelope.duration),
                    allowed,
                    Some(format!("{:x}", Sha256::digest(bytes))),
                )
            }
            _ => return Err(invalid_envelope()),
        };
        Ok(SecretUseAnswer {
            decision: choice.into(),
            duration,
            envelope_sha256: hash,
            envelope_b64url: None,
            signature_b64url: None,
            items: self
                .items
                .iter()
                .map(|item| SecretUseItemDecision {
                    request_id: item.request_id.clone(),
                    decision: if allowed.contains(&item.request_id) {
                        "allow"
                    } else {
                        "decline"
                    }
                    .into(),
                })
                .collect(),
        })
    }
}

/// The refusal for a `secret_use` filing body that is not the closed shape the
/// filer may send: unknown members, or a `dedup_key` from a filer other than the
/// issuing vault.
pub fn closed_body_refusal() -> Refusal {
    invalid_envelope()
}

pub(super) fn normalize(body: Value) -> Result<Value, Refusal> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Filing {
        kind: String,
        secret_use: SecretUse,
        // Only the issuing vault may send this; the handler checks the route.
        #[serde(default)]
        dedup_key: Option<String>,
    }
    let filing: Filing = serde_json::from_value(body).map_err(|_| invalid_envelope())?;
    let mut request = json!({
        "kind": filing.kind, "secret_use": filing.secret_use,
        "title": "Secret use approval", "prompt": "Review the vault's requested access.",
        "options": [{"id":"allow", "label":"Allow", "effect":"grant"}, {"id":"decline", "label":"Decline", "effect":"decline"}],
        "default":"decline", "on_expiry":"deny", "urgency":"normal", "material_damage":false,
        "late_execution":"notify_only", "scope":{}, "target":{"kind":"secret_use", "label":"Vault access"}
    });
    if let Some(key) = filing.dedup_key {
        request["dedup_key"] = json!(key);
    }
    Ok(request)
}
