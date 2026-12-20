//! Closed vault statements and decision bindings. Signature verification belongs
//! to the vault; Cingulate records the hash of the exact envelope the phone used.

use std::collections::HashSet;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{de::DeserializeOwned, Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{lowercase_hex, Refusal};
use cingulate_grant::secret_use as secret_scope;
pub use cingulate_grant::secret_use::StatementRule;

pub(super) const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
const DURATIONS: [&str; 4] = ["once", "hour", "session", "permanent"];

fn invalid() -> Refusal {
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

/// Accepts a key that is either absent (`None`) or a JSON string. A present
/// `null` is refused, so "the key is there" and "the key is missing" can never
/// be confused: a v1 statement must not carry `asking_member_id` at all.
pub(super) fn present_string<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

/// Checks a statement's `v` against its family and the presence of
/// `asking_member_id`.
///
/// The vault writes v1 for a request made on the home computer that holds the
/// vault with a legacy scope, and v2 for a forwarded legacy request. Extended
/// scopes use v3 for both local and forwarded requests. Only forwarded requests
/// carry `asking_member_id`, naming the computer that asked as `fed-computer:`
/// and 32 lowercase hex characters. `member_id` still names the serving vault.
/// `family` keeps secret_use and flow statements apart.
///
/// Cingulate deliberately does not compare `asking_member_id` with this
/// computer's own identity. The home vault sets the field from the paired
/// computer the forwarded request arrived from, as the local subc daemon
/// stamps it on that route (never from the request's own parameters), and
/// grants only a statement whose digest
/// matches the request it stored, so the vault already binds it; a check here
/// would need a call to another module on every card and add a failure mode.
pub(super) fn statement_version_ok(
    v: &str,
    family: &str,
    asking_member_id: Option<&str>,
    member_id: &str,
) -> bool {
    let Some(version) = v.strip_prefix(family).and_then(|v| v.strip_prefix('/')) else {
        return false;
    };
    match (version, asking_member_id) {
        ("v1" | "v3", None) => true,
        ("v2" | "v3", Some(asking)) => asking_member_ok(asking, member_id),
        // Fleet agent-secret statements extend the v3 shape. The caller also
        // checks mode and member_id; flow statements have no v4 version.
        ("v4", None) => family == "ck-secret-use-statement",
        _ => false,
    }
}

fn asking_member_ok(asking: &str, member_id: &str) -> bool {
    asking
        .strip_prefix("fed-computer:")
        .is_some_and(|hex| lowercase_hex(hex, 32))
        // The home vault never forwards to itself.
        && asking != member_id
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

fn canonical_json(
    encoded: &str,
    invalid: fn() -> Refusal,
    rule_refusal: impl Fn(&str) -> Refusal,
) -> Result<(Value, Vec<u8>), Refusal> {
    let (value, bytes) = decode_json(encoded).map_err(|_| invalid())?;
    if !safe_numbers(&value) {
        return Err(invalid());
    }
    check_canonical(&value, &bytes)
        .map_err(|_| rule_refusal("bytes must equal their canonical JSON encoding"))?;
    Ok((value, bytes))
}

pub(super) fn canonical<T: DeserializeOwned>(encoded: &str) -> Result<(T, Vec<u8>), Refusal> {
    let (value, bytes) = canonical_json(encoded, invalid, |_| invalid())?;
    let parsed = serde_json::from_value(value).map_err(|_| invalid())?;
    Ok((parsed, bytes))
}

pub(super) fn parse_statement<T: DeserializeOwned>(
    encoded: &str,
    invalid: fn() -> Refusal,
    rule_refusal: impl Fn(&str) -> Refusal,
) -> Result<(T, Value), Refusal> {
    let (value, _) = canonical_json(encoded, invalid, &rule_refusal)?;
    let parsed = T::deserialize(&value)
        .map_err(|_| secret_scope::shape_error(&value).map_or_else(invalid, rule_refusal))?;
    Ok((parsed, value))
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UseStatement {
    pub v: String,
    pub request_id: String,
    pub member_id: String,
    /// Fleet statements require `mode: "fleet"`; older versions omit the key.
    #[serde(default, deserialize_with = "present_string")]
    pub mode: Option<String>,
    /// The paired computer the agent asked from; present exactly for forwarded
    /// requests (v2, forwarded v3, or forwarded local-use v1).
    #[serde(default, deserialize_with = "present_string")]
    pub asking_member_id: Option<String>,
    pub agent_id: Option<String>,
    pub scope: StatementScope,
    pub coverage: String,
    pub secret: Option<StatementSecret>,
    pub r#use: StatementUse,
    pub durations: Vec<String>,
    pub request_expires_at_ms: u64,
    pub program: Option<LocalProgram>,
    pub key: Option<StatementKey>,
    pub target: Option<LocalTarget>,
    pub command: Option<String>,
    pub workdir: Option<String>,
    pub purpose: Option<String>,
    pub expects: Option<String>,
    pub undoable: Option<Undoable>,
}

#[derive(Debug, Deserialize)]
#[serde(try_from = "String")]
pub enum LocalProgram {
    Sudo,
    Ssh,
}

impl TryFrom<String> for LocalProgram {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "sudo" => Ok(Self::Sudo),
            "ssh" => Ok(Self::Ssh),
            _ => Err("invalid local program"),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(try_from = "String")]
pub enum LocalUse {
    SudoPassword,
    SshSign,
}

impl TryFrom<String> for LocalUse {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "sudo_password" => Ok(Self::SudoPassword),
            "ssh_sign" => Ok(Self::SshSign),
            _ => Err("invalid local use"),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(try_from = "String")]
pub enum Undoable {
    Yes,
    No,
    Unknown,
}

impl TryFrom<String> for Undoable {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "yes" => Ok(Self::Yes),
            "no" => Ok(Self::No),
            "unknown" => Ok(Self::Unknown),
            _ => Err("invalid undoable value"),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatementKey {
    pub credential_id: String,
    pub incarnation: String,
    pub fingerprint: String,
}

#[derive(Debug, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum LocalTarget {
    Sudo {
        user: String,
    },
    Ssh {
        user: String,
        host: String,
        port: u16,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatementScope {
    pub owner: String,
    pub kind: String,
    pub r#ref: String,
    pub epoch: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatementSecret {
    pub name: String,
    pub kind: String,
    pub incarnation: String,
}

#[derive(Debug, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum StatementUse {
    Local(LocalUse),
    ApiKey {
        host: String,
        // Signed legacy statements always emit this key, using "" for no prefix.
        path_prefix: String,
        location: String,
    },
    Login {
        origin: String,
    },
    ExtendedApiKey {
        rules: Vec<StatementRule>,
        location: String,
    },
    ExtendedLogin {
        origins: Vec<String>,
    },
}

/// Which `use` shapes a statement version admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UseForms {
    /// v1 and v2: only the flat `{host, path_prefix, location}` and `{origin}`.
    Flat,
    /// v3: only `{rules, location}` and `{origins}`.
    Extended,
    /// Fleet v4: the vault writes the same `use` a v2 or v3 statement would
    /// carry for the saved secret, so either family is accepted. The flat forms
    /// must then also match the secret kind, as the extended forms always do.
    Either,
}

impl StatementUse {
    fn shape_ok(&self, forms: UseForms, kind: &str) -> bool {
        match (self, forms) {
            (Self::Local(_), _) => false,
            (Self::ApiKey { .. } | Self::Login { .. }, UseForms::Flat) => true,
            (Self::ApiKey { .. }, UseForms::Either) => kind == "agent_api_key",
            (Self::Login { .. }, UseForms::Either) => kind == "site_login",
            (Self::ApiKey { .. } | Self::Login { .. }, UseForms::Extended) => false,
            (Self::ExtendedApiKey { .. }, UseForms::Extended | UseForms::Either) => {
                kind == "agent_api_key"
            }
            (Self::ExtendedLogin { .. }, UseForms::Extended | UseForms::Either) => {
                kind == "site_login"
            }
            (Self::ExtendedApiKey { .. } | Self::ExtendedLogin { .. }, UseForms::Flat) => false,
        }
    }

    fn validate_scope(&self) -> Result<(), &'static str> {
        match self {
            Self::ApiKey {
                host,
                path_prefix,
                location,
            } => secret_scope::flat_api_key(host, path_prefix, location),
            Self::ExtendedApiKey { rules, location } => {
                secret_scope::extended_api_key(rules, location)
            }
            Self::ExtendedLogin { origins } => secret_scope::origins(origins),
            Self::Login { origin } => secret_scope::origin(origin),
            Self::Local(_) => Ok(()),
        }
        .map_err(|error| error.message)
    }
}

impl UseStatement {
    pub fn is_local(&self) -> bool {
        matches!(
            self.v.as_str(),
            "ck-secret-local-use-statement/v1" | "ck-secret-local-use-statement/v2"
        )
    }

    pub fn is_fleet(&self) -> bool {
        matches!(
            self.v.as_str(),
            "ck-secret-use-statement/v4" | "ck-secret-local-use-statement/v2"
        )
    }

    fn fleet_shape_ok(&self) -> bool {
        if self.is_fleet() {
            self.mode.as_deref() == Some("fleet")
                && self.asking_member_id.is_none()
                && self
                    .member_id
                    .strip_prefix("fed-computer:")
                    .is_some_and(|id| lowercase_hex(id, 32))
        } else {
            self.mode.is_none()
        }
    }

    fn shape_ok(&self, value: &Value, validation: StatementValidation) -> bool {
        const LOCAL_FIELDS: [&str; 8] = [
            "program", "key", "target", "command", "workdir", "purpose", "expects", "undoable",
        ];
        if !self.fleet_shape_ok()
            || (validation == StatementValidation::Filing
                && self.is_fleet()
                && self
                    .durations
                    .iter()
                    .any(|duration| !["once", "session"].contains(&duration.as_str())))
            || (validation == StatementValidation::Filing
                && self.is_fleet()
                && self.is_local()
                && self.durations != ["once"])
        {
            return false;
        }
        if !self.is_local() {
            return statement_version_ok(
                &self.v,
                "ck-secret-use-statement",
                self.asking_member_id.as_deref(),
                &self.member_id,
            ) && self.secret.as_ref().is_some_and(|secret| {
                let forms = match self.v.as_str() {
                    "ck-secret-use-statement/v3" => UseForms::Extended,
                    "ck-secret-use-statement/v4" => UseForms::Either,
                    _ => UseForms::Flat,
                };
                self.r#use.shape_ok(forms, &secret.kind)
            }) && LOCAL_FIELDS.iter().all(|field| value.get(field).is_none());
        }

        if self
            .asking_member_id
            .as_deref()
            .is_some_and(|asking| !asking_member_ok(asking, &self.member_id))
            || self.command.is_none()
            || self.workdir.is_none()
        {
            return false;
        }
        // The vault owns text limits and target grammar. Only the signed
        // member shapes and the closed program/use pairs are checked here.
        match (&self.program, &self.r#use, &self.target) {
            (
                Some(LocalProgram::Sudo),
                StatementUse::Local(LocalUse::SudoPassword),
                Some(LocalTarget::Sudo { .. }),
            ) => {
                self.secret
                    .as_ref()
                    .is_some_and(|secret| secret.kind == "local_program")
                    && value.get("key").is_none()
                    && self
                        .purpose
                        .as_ref()
                        .is_some_and(|purpose| !purpose.is_empty())
                    && self.expects.is_some()
                    && self.undoable.is_some()
                    && self.durations == ["once"]
            }
            (
                Some(LocalProgram::Ssh),
                StatementUse::Local(LocalUse::SshSign),
                Some(LocalTarget::Ssh { .. }),
            ) => {
                self.key.is_some()
                    && ["secret", "expects", "undoable", "purpose"]
                        .iter()
                        .all(|field| value.get(field).is_none())
                    && self
                        .durations
                        .iter()
                        .all(|duration| ["once", "hour", "session"].contains(&duration.as_str()))
                    && self.durations.iter().collect::<HashSet<_>>().len() == self.durations.len()
            }
            _ => false,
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
            "session" => 86_400_000,
            _ => return Err(invalid("fleet envelope duration must be once or session")),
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
            let (statement, value): (UseStatement, _) =
                parse_statement(&item.statement_b64url, invalid, refusal)?;
            // Every vault statement carries agent_id, using null for no agent.
            if value.get("agent_id").is_none()
                || !statement.shape_ok(&value, validation)
                || !ulid(&item.request_id)
                || statement.request_id != item.request_id
                || !seen.insert(&item.request_id)
                || statement.durations.is_empty()
                || statement
                    .durations
                    .iter()
                    .any(|d| !DURATIONS.contains(&d.as_str()))
            {
                return Err(invalid());
            }
            if let Some(first) = statements.first() {
                if first.member_id != statement.member_id {
                    return Err(refusal("member_id must match the first statement"));
                }
                if first.asking_member_id != statement.asking_member_id {
                    return Err(refusal(
                        "asking_member_id must match the first statement, including when absent",
                    ));
                }
                if first.agent_id != statement.agent_id || first.is_local() != statement.is_local()
                {
                    return Err(invalid());
                }
            }
            if validation == StatementValidation::Filing {
                statement.r#use.validate_scope().map_err(refusal)?;
            }
            statements.push(statement);
        }
        Ok(statements)
    }

    pub fn fleet_machine_id(&self) -> Result<Option<String>, Refusal> {
        let statements = self.parse_statements(StatementValidation::Retained)?;
        Ok(statements
            .iter()
            .find(|statement| statement.is_fleet())
            .map(|statement| {
                statement
                    .member_id
                    .strip_prefix("fed-computer:")
                    .expect("fleet statement member shape")
                    .to_owned()
            }))
    }

    pub fn expires_at_ms(&self) -> Result<i64, Refusal> {
        Ok(self
            .statements()?
            .iter()
            .map(|s| s.request_expires_at_ms)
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
            if signature_bytes.len() > 72 || !ecdsa_der_shape(&signature_bytes) {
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
                        if !statement.durations.contains(&envelope.duration) {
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

// Check only the DER container and integer encoding. The vault verifies the
// signature against the device's consent key after reading the answer.
fn ecdsa_der_shape(bytes: &[u8]) -> bool {
    fn integer(bytes: &[u8]) -> Option<&[u8]> {
        let [0x02, len @ 1..=33, body @ ..] = bytes else {
            return None;
        };
        let (value, rest) = body.split_at_checked(usize::from(*len))?;
        let [first, tail @ ..] = value else {
            return None;
        };
        if first & 0x80 != 0
            || (*len == 33 && *first != 0)
            || (*first == 0 && tail.first().is_some_and(|next| next & 0x80 == 0))
        {
            return None;
        }
        Some(rest)
    }

    match bytes {
        [0x30, len @ 6..=70, body @ ..] if usize::from(*len) == body.len() => integer(body)
            .and_then(integer)
            .is_some_and(|rest| rest.is_empty()),
        _ => false,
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
