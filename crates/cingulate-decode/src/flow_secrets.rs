//! Vault approvals bound to one installed flow version, not to an agent scope.

use std::collections::HashSet;

use cingulate_grant::{secret_use as secret_scope, Decision, Holder};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

use crate::{
    lowercase_hex,
    secret_use::{
        parse_statement, present_string, statement_version_ok, EnvelopeScope, StatementRule,
        StatementValidation,
    },
    GrantCardBody, Refusal, SecretUse, SecretUseAnswer, SecretUseItem,
};

const USE_V2: &str = "ck-secret-use-statement/v2";
const FLOW_V2: &str = "ck-secret-flow-statement/v2";
const USE_V3: &str = "ck-secret-use-statement/v3";
const FLOW_V3: &str = "ck-secret-flow-statement/v3";
const CREDENTIAL_V1: &str = "ck-secret-flow-credential-statement/v1";
const CONNECT_V1: &str = "ck-secret-flow-connect-statement/v1";
const CREDENTIAL_V2: &str = "ck-secret-flow-credential-statement/v2";
const CONNECT_V2: &str = "ck-secret-flow-connect-statement/v2";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FlowIdentity {
    pub flow_id: String,
    pub version: u64,
    pub code_hash: String,
    pub install_id: String,
}

impl FlowIdentity {
    fn validate(&self) -> Result<(), Refusal> {
        let printable =
            |s: &str| (1..=256).contains(&s.len()) && s.bytes().all(|b| (0x20..=0x7e).contains(&b));
        if !printable(&self.flow_id)
            || !printable(&self.install_id)
            || !(1..=(1 << 53) - 1).contains(&self.version)
            || !lowercase_hex(&self.code_hash, 64)
        {
            return Err(invalid_identity());
        }
        Ok(())
    }
}

fn invalid_identity() -> Refusal {
    Refusal::new("elicitation_invalid_flow_identity", "invalid flow_identity")
}

fn invalid() -> Refusal {
    Refusal::new(
        "elicitation_invalid_flow_secrets",
        "invalid flow secret statements",
    )
    .reason("statement_invalid")
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FlowStatement {
    v: String,
    #[serde(default, deserialize_with = "present_string")]
    mode: Option<String>,
    request_id: String,
    member_id: String,
    /// The paired computer the flow runs on; present exactly for forwarded
    /// requests (v2, or forwarded v3).
    #[serde(default, deserialize_with = "present_string")]
    asking_member_id: Option<String>,
    flow: FlowIdentity,
    #[serde(default, deserialize_with = "present_subject")]
    secret: Option<crate::secret_use::StatementSecret>,
    #[serde(default, deserialize_with = "present_subject")]
    credential: Option<StatementCredential>,
    #[serde(default, deserialize_with = "present_subject")]
    connect: Option<StatementConnect>,
    r#use: FlowUse,
    durations: Vec<String>,
    request_expires_at_ms: u64,
}

// An unused subject key must be absent, not null.
fn present_subject<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatementCredential {
    #[serde(rename = "id")]
    _id: String,
    #[serde(rename = "incarnation")]
    _incarnation: String,
    #[serde(rename = "name")]
    _name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatementConnect {
    #[serde(rename = "connect_ref")]
    _connect_ref: String,
    #[serde(rename = "name")]
    _name: String,
    #[serde(rename = "provider")]
    _provider: String,
}

impl FlowStatement {
    fn is_fleet_entry(&self) -> bool {
        matches!(self.v.as_str(), CREDENTIAL_V2 | CONNECT_V2)
    }

    fn validate_shape(&self) -> Result<bool, Refusal> {
        if self.mode.as_deref() != self.is_fleet_entry().then_some("fleet") {
            return Err(invalid());
        }
        match (&self.secret, &self.credential, &self.connect) {
            (None, Some(_), None) if matches!(self.v.as_str(), CREDENTIAL_V1 | CREDENTIAL_V2) => {
                self.validate_entry_shape()
            }
            (None, None, Some(_)) if matches!(self.v.as_str(), CONNECT_V1 | CONNECT_V2) => {
                self.validate_entry_shape()
            }
            (Some(secret), None, None)
                if statement_version_ok(
                    &self.v,
                    "ck-secret-flow-statement",
                    self.asking_member_id.as_deref(),
                    &self.member_id,
                ) && self.r#use.shape_ok(self.v == FLOW_V3, &secret.kind)
                    // Extended scopes reserve the v3 tags even locally; every
                    // forwarded request also reserves the legacy v2 tags.
                    && !(self.v == FLOW_V3
                        && matches!(self.flow.flow_id.as_str(), USE_V3 | FLOW_V3))
                    && !(self.asking_member_id.is_some()
                        && matches!(self.flow.flow_id.as_str(), USE_V2 | FLOW_V2)) =>
            {
                Ok(false)
            }
            _ => Err(invalid()),
        }
    }

    fn validate_entry_shape(&self) -> Result<bool, Refusal> {
        if self.asking_member_id.is_some() || !self.r#use.is_v1_shape() {
            return Err(invalid());
        }
        Ok(true)
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum FlowUse {
    ApiKey {
        host: String,
        // Signed legacy statements always emit this key, using "" for no prefix.
        path_prefix: String,
        location: String,
        methods: Vec<String>,
    },
    Login {
        origin: String,
    },
    ExtendedApiKey {
        rules: Vec<StatementRule>,
        location: String,
        methods: Vec<String>,
    },
    ExtendedLogin {
        origins: Vec<String>,
    },
}

impl FlowUse {
    fn is_v1_shape(&self) -> bool {
        matches!(self, Self::ApiKey { .. } | Self::Login { .. })
    }

    fn shape_ok(&self, v3: bool, kind: &str) -> bool {
        match self {
            Self::ApiKey { .. } | Self::Login { .. } => !v3,
            Self::ExtendedApiKey { .. } => v3 && kind == "agent_api_key",
            Self::ExtendedLogin { .. } => v3 && kind == "site_login",
        }
    }

    fn validate_scope(&self) -> Result<(), &'static str> {
        match self {
            Self::ApiKey {
                host,
                path_prefix,
                location,
                ..
            } => secret_scope::flat_api_key(host, path_prefix, location),
            Self::ExtendedApiKey {
                rules, location, ..
            } => secret_scope::extended_api_key(rules, location),
            Self::ExtendedLogin { origins } => secret_scope::origins(origins),
            Self::Login { origin } => secret_scope::origin(origin),
        }
        .map_err(|error| error.message)
    }

    fn methods(&self) -> Option<&[String]> {
        match self {
            Self::ApiKey { methods, .. } | Self::ExtendedApiKey { methods, .. } => Some(methods),
            Self::Login { .. } | Self::ExtendedLogin { .. } => None,
        }
    }
}

/// A grant entry on an automation install card: the vault's prepared, unsigned
/// `fleet-grant/v1` record and its one-row `grant-payload/v2` payload. The
/// card's approval signs it the way a grant card's approval signs its record.
#[derive(Debug, Clone)]
pub struct FlowGrant {
    /// Position of the entry in `flow_install.secrets`.
    pub index: usize,
    pub request_id: String,
    pub grant_id: String,
    /// The machine id on the row's automation holder. Decoding cannot know
    /// this computer's Connected Devices id, so the module compares it before
    /// the card is stored.
    pub machine_id: String,
    pub body: GrantCardBody,
}

pub struct FlowInstallSecrets {
    pub identity: FlowIdentity,
    /// The statement entries only; grant entries are in `grants`.
    pub approvals: SecretUse,
    pub grants: Vec<FlowGrant>,
    /// Whether a reader must declare `flow-install-entry-statements`: the card
    /// has a saved-key or connection statement, or has statement entries next
    /// to grant entries.
    pub requires_entry_statements: bool,
    pub requires_fleet_statements: bool,
    /// The `flow_install.secrets` position of each statement in
    /// `approvals.items`, so refusals name the entry the filer sent.
    statement_indices: Vec<usize>,
}

enum Entry {
    Statement(SecretUseItem),
    Grant {
        request_id: String,
        body: GrantCardBody,
    },
}

/// The issuer of every grant carried on an automation install card.
const VAULT_ISSUER: &str = "claustrum";

fn entry_field(index: usize, field: &str, detail: &str) -> Refusal {
    Refusal::invalid(format!("flow_install.secrets[{index}].{field}: {detail}"))
}

/// Prefix a grant body refusal, which names a `grant.` field, with its entry.
fn in_entry(index: usize, refusal: Refusal) -> Refusal {
    Refusal {
        message: format!("flow_install.secrets[{index}].{}", refusal.message),
        ..refusal
    }
}

fn parse_entry(index: usize, entry: &Value) -> Result<Entry, Refusal> {
    let shape = || invalid().reason("request_shape");
    let object = entry.as_object().ok_or_else(shape)?;
    if object.contains_key("statement_b64url") && object.contains_key("grant") {
        return Err(Refusal::invalid(format!(
            "flow_install.secrets[{index}]: an entry carries statement_b64url or grant, never both"
        )));
    }
    let Some(grant) = object.get("grant") else {
        return serde_json::from_value(entry.clone())
            .map(Entry::Statement)
            .map_err(|_| shape());
    };
    // Never quote a caller's key in a refusal message.
    if object
        .keys()
        .any(|key| !matches!(key.as_str(), "request_id" | "grant"))
    {
        return Err(Refusal::invalid(format!(
            "flow_install.secrets[{index}]: unknown member"
        )));
    }
    let request_id = object
        .get("request_id")
        .and_then(Value::as_str)
        .ok_or_else(|| entry_field(index, "request_id", "expected a string"))?;
    let grant = grant
        .as_object()
        .ok_or_else(|| entry_field(index, "grant", "expected an object"))?;
    if grant
        .keys()
        .any(|key| !matches!(key.as_str(), "record_b64url" | "payload_b64url"))
    {
        return Err(entry_field(index, "grant", "unknown member"));
    }
    let encoded = |key: &str| {
        grant
            .get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| entry_field(index, &format!("grant.{key}"), "expected a string"))
    };
    Ok(Entry::Grant {
        request_id: request_id.to_owned(),
        body: GrantCardBody {
            record_b64url: encoded("record_b64url")?,
            payload_b64url: encoded("payload_b64url")?,
            subject_names: None,
        },
    })
}

/// Check a grant entry as a grant card is checked (record, payload, digest and
/// issue time), plus the rules for an automation install: the vault issues it,
/// it grants use, and its one row is held by this card's automation.
fn grant_entry(
    identity: &FlowIdentity,
    index: usize,
    request_id: String,
    body: GrantCardBody,
) -> Result<FlowGrant, Refusal> {
    if !super::secret_use::ulid(&request_id) {
        return Err(entry_field(index, "request_id", "expected a ULID"));
    }
    let payload = body.payload().map_err(|error| in_entry(index, error))?;
    if body
        .record_issuer()
        .map_err(|error| in_entry(index, error))?
        != VAULT_ISSUER
    {
        return Err(entry_field(
            index,
            "grant.record_b64url.issuer",
            "must be claustrum",
        ));
    }
    if payload.issuer() != VAULT_ISSUER {
        return Err(entry_field(
            index,
            "grant.payload_b64url.issuer",
            "must be claustrum",
        ));
    }
    if payload.decision() != Decision::Use {
        return Err(entry_field(
            index,
            "grant.payload_b64url.decision",
            "must be use",
        ));
    }
    let [row] = payload.rows() else {
        return Err(entry_field(
            index,
            "grant.payload_b64url.rows",
            "must hold exactly one row",
        ));
    };
    let machine_id = match row.holder() {
        Holder::Flow {
            machine_id,
            flow_id,
            install_id,
            version,
            code_hash,
        } if *flow_id == identity.flow_id
            && *install_id == identity.install_id
            && u64::try_from(*version) == Ok(identity.version)
            && *code_hash == identity.code_hash =>
        {
            machine_id.clone()
        }
        _ => {
            return Err(entry_field(
                index,
                "grant.payload_b64url.rows[0].holder",
                "must be a flow holder equal to flow_identity",
            ))
        }
    };
    Ok(FlowGrant {
        index,
        request_id,
        grant_id: payload.grant_id().to_owned(),
        machine_id,
        body,
    })
}

impl FlowInstallSecrets {
    pub fn decode(body: &Map<String, Value>) -> Result<Option<Self>, Refusal> {
        Self::decode_with(body, StatementValidation::Filing)
    }

    pub(super) fn decode_with(
        body: &Map<String, Value>,
        validation: StatementValidation,
    ) -> Result<Option<Self>, Refusal> {
        let (identity, secrets) = match (body.get("flow_identity"), body.get("secrets")) {
            (None, None) => return Ok(None),
            (Some(identity), Some(secrets)) => (identity, secrets),
            _ => {
                return Err(Refusal::new(
                    "elicitation_flow_secrets_pair_required",
                    "flow_identity and secrets must be supplied together",
                ))
            }
        };
        let identity: FlowIdentity =
            serde_json::from_value(identity.clone()).map_err(|_| invalid_identity())?;
        identity.validate()?;
        let entries = secrets
            .as_array()
            .filter(|entries| (1..=16).contains(&entries.len()))
            .ok_or_else(|| invalid().reason("request_shape"))?;
        let mut items = Vec::new();
        let mut statement_indices = Vec::new();
        let mut grant_entries = Vec::new();
        for (index, entry) in entries.iter().enumerate() {
            match parse_entry(index, entry)? {
                Entry::Statement(item) => {
                    statement_indices.push(index);
                    items.push(item);
                }
                Entry::Grant { request_id, body } => {
                    grant_entries.push((index, request_id, body));
                }
            }
        }
        let mut result = Self {
            identity,
            approvals: SecretUse { items },
            grants: Vec::new(),
            requires_entry_statements: false,
            requires_fleet_statements: false,
            statement_indices,
        };
        (
            _,
            result.requires_entry_statements,
            result.requires_fleet_statements,
        ) = result.validate_statements(validation)?;
        // A home vault files statements, never grant rows. Keep previously
        // filed cards readable and answerable under their original rules.
        if let (Some(&statement), Some(&(grant, _, _)), StatementValidation::Filing, false) = (
            result.statement_indices.first(),
            grant_entries.first(),
            validation,
            result.requires_fleet_statements,
        ) {
            let (index, field) = if statement < grant {
                (grant, "grant")
            } else {
                (statement, "statement_b64url")
            };
            return Err(entry_field(
                index,
                field,
                "grant entries cannot appear with home statements",
            ));
        }
        let mut grant_ids = HashSet::new();
        for (index, request_id, body) in grant_entries {
            let grant = grant_entry(&result.identity, index, request_id, body)?;
            if !grant_ids.insert(grant.grant_id.clone()) {
                return Err(entry_field(
                    index,
                    "grant.payload_b64url.grant_id",
                    "repeats the grant id of an earlier entry",
                ));
            }
            result.grants.push(grant);
        }
        // Statement entries are checked against each other above; a grant
        // entry's request id must also differ from every other entry's.
        let mut request_ids = HashSet::new();
        if !result
            .approvals
            .items
            .iter()
            .map(|item| &item.request_id)
            .chain(result.grants.iter().map(|grant| &grant.request_id))
            .all(|id| request_ids.insert(id))
        {
            return Err(Refusal::new(
                "elicitation_duplicate_request_id",
                "duplicate secret request id",
            ));
        }
        result.requires_entry_statements |=
            !result.grants.is_empty() && !result.approvals.items.is_empty();
        Ok(Some(result))
    }

    fn validate_statements(
        &self,
        validation: StatementValidation,
    ) -> Result<(i64, bool, bool), Refusal> {
        let mut seen = HashSet::new();
        // The asking computer of the first statement; every later statement
        // must name the same one, or all must omit it.
        let mut asking: Option<Option<String>> = None;
        // One home vault holds the account's flow grants and agent secrets.
        let mut member: Option<String> = None;
        let mut requires_entry_statements = false;
        let mut fleet = None;
        self.approvals
            .items
            .iter()
            .zip(&self.statement_indices)
            .map(|(item, &index)| {
                let refusal = |problem: &str| match validation {
                    StatementValidation::Filing => Refusal::new(
                        "elicitation_invalid_flow_secrets",
                        format!("flow_install.secrets[{index}] statement {problem}"),
                    )
                    .reason("statement_invalid"),
                    StatementValidation::Retained => invalid(),
                };
                let (statement, _): (FlowStatement, _) =
                    parse_statement(&item.statement_b64url, invalid, refusal)?;
                requires_entry_statements |= statement.validate_shape()?;
                let is_fleet = statement.is_fleet_entry();
                if *fleet.get_or_insert(is_fleet) != is_fleet {
                    return Err(entry_field(
                        index,
                        "statement_b64url",
                        "fleet and home statements cannot appear on the same card",
                    ));
                }
                if *member.get_or_insert_with(|| statement.member_id.clone()) != statement.member_id
                {
                    return Err(refusal("member_id must match the first statement"));
                }
                if *asking.get_or_insert_with(|| statement.asking_member_id.clone())
                    != statement.asking_member_id
                {
                    return Err(refusal(
                        "asking_member_id must match the first statement, including when absent",
                    ));
                }
                if !super::secret_use::ulid(&item.request_id)
                    || statement.request_id != item.request_id
                {
                    return Err(invalid());
                }
                if !seen.insert(&item.request_id) {
                    return Err(Refusal::new(
                        "elicitation_duplicate_request_id",
                        "duplicate secret request id",
                    ));
                }
                if statement.flow != self.identity {
                    return Err(Refusal::new(
                        "elicitation_flow_identity_mismatch",
                        "statement flow must equal flow_identity",
                    ));
                }
                if statement.durations != ["version"] {
                    return Err(Refusal::new(
                        "elicitation_invalid_flow_durations",
                        "flow durations must be exactly version",
                    ));
                }
                if let Some(methods) = statement.r#use.methods() {
                    secret_scope::methods(methods)
                        .map_err(|problem| refusal(problem).reason("methods_invalid"))?;
                }
                if validation == StatementValidation::Filing {
                    statement.r#use.validate_scope().map_err(refusal)?;
                }
                i64::try_from(statement.request_expires_at_ms)
                    .map_err(|_| invalid().reason("expiry_invalid"))
            })
            .try_fold(i64::MAX, |earliest, expiry| Ok(earliest.min(expiry?)))
            .map(|earliest| (earliest, requires_entry_statements, fleet == Some(true)))
    }

    /// The earliest statement deadline, or `i64::MAX` when the card has only
    /// grant entries; see `grant_delivery` for those.
    pub fn expires_at_ms(&self) -> Result<i64, Refusal> {
        self.validate_statements(StatementValidation::Filing)
            .map(|(expiry, _, _)| expiry)
    }

    /// The earliest grant delivery deadline, which bounds the card as a grant
    /// card's record bounds it. As for a grant card, a passed deadline or a
    /// filed card expiry after one refuses the filing.
    pub fn grant_delivery(&self, now_ms: i64, ttl_ms: Option<i64>) -> Result<Option<i64>, Refusal> {
        let mut earliest = None;
        for grant in &self.grants {
            let delivery = grant
                .body
                .deadline(now_ms, None)
                .map_err(|error| in_entry(grant.index, error))?;
            if ttl_ms.is_some_and(|ttl| now_ms.saturating_add(ttl) > delivery) {
                return Err(Refusal::invalid(format!(
                    "expires_in_ms: card expiry exceeds flow_install.secrets[{}].grant deliver_until_ms",
                    grant.index
                )));
            }
            earliest = Some(earliest.map_or(delivery, |earliest: i64| earliest.min(delivery)));
        }
        Ok(earliest)
    }

    /// Record the home statements' answer. Fleet statements are approved
    /// separately at the vault, so this answer carries no statement binding.
    pub fn answer(
        &self,
        choice: &str,
        device: Option<&str>,
        encoded: Option<&str>,
    ) -> Result<Option<SecretUseAnswer>, Refusal> {
        if self.requires_fleet_statements {
            return if encoded.is_some() {
                Err(Self::fleet_envelope_refusal())
            } else {
                Ok(None)
            };
        }
        if self.approvals.items.is_empty() {
            return match encoded {
                None => Ok(None),
                Some(_) => Err(Refusal::new(
                    "invalid_params",
                    "envelope_b64url requires a statement entry",
                )),
            };
        }
        self.approvals
            .answer_items(choice, device, encoded, EnvelopeScope::Flow)
            .map(Some)
    }

    pub fn fleet_envelope_refusal() -> Refusal {
        Refusal::new(
            "invalid_params",
            "envelope_b64url is not accepted for fleet flow install statements",
        )
    }
}

#[cfg(test)]
#[path = "../../cingulate-vectors/tests/support/connect_flow_samples.rs"]
mod connect_flow_samples;

#[cfg(test)]
mod tests {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use cingulate_grant::{
        Action, Effect, GrantInput, GrantPayload, RowInput, SecretDestination, SecretKind, Subject,
        SubjectKind,
    };
    use cortexkit_fleet_records::{Computers, Grant, Record};
    use serde_json::json;

    use super::*;

    const LOCAL: &str = "10000000000000000000000000000000";
    const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn grant(id: u8, delivery: u64) -> Value {
        let payload = GrantPayload::encode(
            GrantInput {
                grant_id: format!("{id:02x}").repeat(16),
                issuer: VAULT_ISSUER.into(),
                decision: Decision::Use,
                rows: vec![RowInput {
                    holder: Holder::Flow {
                        machine_id: LOCAL.into(),
                        flow_id: "daily-fetch".into(),
                        install_id: "install-A".into(),
                        version: 7,
                        code_hash: HASH.into(),
                    },
                    subject: Subject {
                        kind: SubjectKind::Secret,
                        id: "github-token".into(),
                        destination: Some(SecretDestination {
                            kind: SecretKind::SiteLogin,
                            r#use: json!({"origin":"https://accounts.example.com"}),
                            machine_id: None,
                        }),
                    },
                    actions: vec![Action {
                        id: "use".into(),
                        effect: Effect::Send,
                        label: "Use this secret".into(),
                        definition_digest:
                            "68830269f3dbeae0fb95c89a3522b703a9dde4cfd673c99db667954f3e4f8bbe"
                                .into(),
                    }],
                    groups: vec![],
                    methods: None,
                    resource: None,
                }],
                computers: vec![LOCAL.into()],
                expires_at_ms: None,
                replaces: vec![],
            },
            500,
        )
        .unwrap();
        let record = Grant {
            id: payload.grant_id().into(),
            fleet_id: "12".repeat(16),
            issuer: VAULT_ISSUER.into(),
            computers: Computers::Listed(vec![LOCAL.into()]),
            payload_digest: payload.payload_digest(),
            issued_at_ms: 500,
            deliver_until_ms: delivery,
        };
        json!({
            "record_b64url":URL_SAFE_NO_PAD.encode(Record::Grant(record).canonical_bytes().unwrap()),
            "payload_b64url":URL_SAFE_NO_PAD.encode(payload.canonical_bytes()),
        })
    }

    fn body(secrets: Value) -> Map<String, Value> {
        json!({"flow_identity":{"flow_id":"daily-fetch","install_id":"install-A","version":7,"code_hash":HASH},
            "secrets":secrets})
        .as_object()
        .unwrap()
        .clone()
    }

    fn statement(tagged: bool) -> Value {
        let source = connect_flow_samples::source(tagged);
        let reply = &connect_flow_samples::requests(&source, "connection-item")[0]["reply"];
        json!({"request_id":reply["request_id"],"statement_b64url":reply["statement_b64url"]})
    }

    #[test]
    fn grant_entries_keep_their_position_beside_statement_entries() {
        check_grant_entry_positions(false);
    }

    #[test]
    fn grant_entries_keep_their_position_beside_tagged_statement_entries() {
        check_grant_entry_positions(true);
    }

    fn check_grant_entry_positions(tagged: bool) {
        let decoded = FlowInstallSecrets::decode(&body(json!([
            statement(tagged),
            {"request_id":"01HF7YAT000000000000000011","grant":grant(0x31, 10_000)},
        ])))
        .unwrap()
        .unwrap();
        assert_eq!(decoded.approvals.items.len(), 1);
        let [entry] = &decoded.grants[..] else {
            panic!("one grant entry")
        };
        assert_eq!(
            (entry.index, entry.machine_id.as_str()),
            (1, LOCAL),
            "the entry's position names it in refusals and served rows"
        );
        assert_eq!(entry.grant_id, "31".repeat(16));
        // Statement entries beside grant entries need the entry-statements reader.
        assert!(decoded.requires_entry_statements);
        let grants_only = FlowInstallSecrets::decode(&body(json!([
            {"request_id":"01HF7YAT000000000000000011","grant":grant(0x31, 10_000)},
        ])))
        .unwrap()
        .unwrap();
        assert!(!grants_only.requires_entry_statements);
        assert_eq!(grants_only.expires_at_ms().unwrap(), i64::MAX);
    }

    #[test]
    fn grant_delivery_bounds_the_card_like_a_grant_card() {
        let decoded = FlowInstallSecrets::decode(&body(json!([
            {"request_id":"01HF7YAT000000000000000011","grant":grant(0x31, 10_000)},
            {"request_id":"01HF7YAT000000000000000012","grant":grant(0x32, 8_000)},
        ])))
        .unwrap()
        .unwrap();
        assert_eq!(decoded.grant_delivery(1_000, None).unwrap(), Some(8_000));
        assert_eq!(
            decoded.grant_delivery(1_000, Some(7_000)).unwrap(),
            Some(8_000)
        );
        let late = decoded.grant_delivery(1_000, Some(7_001)).unwrap_err();
        assert_eq!(late.code, "elicitation_invalid_request");
        assert!(
            late.message.contains("flow_install.secrets[1].grant"),
            "{late}"
        );
        let passed = decoded.grant_delivery(8_000, None).unwrap_err();
        assert_eq!(
            passed.message,
            "flow_install.secrets[1].grant.record_b64url.deliver_until_ms: has passed"
        );
    }

    #[test]
    fn grant_only_answers_record_no_statement_binding() {
        let decoded = FlowInstallSecrets::decode(&body(json!([
            {"request_id":"01HF7YAT000000000000000011","grant":grant(0x31, 10_000)},
        ])))
        .unwrap()
        .unwrap();
        assert_eq!(decoded.answer("allow", Some(LOCAL), None).unwrap(), None);
        assert_eq!(decoded.answer("decline", None, None).unwrap(), None);
        assert_eq!(
            decoded.answer("allow", None, Some("e30")).unwrap_err().code,
            "invalid_params"
        );
    }

    #[test]
    fn grant_entry_shape_refusals_name_the_entry() {
        for (entry, message) in [
            (
                json!({"request_id":"01HF7YAT000000000000000011","grant":"x"}),
                "flow_install.secrets[0].grant: expected an object",
            ),
            (
                json!({"request_id":"01HF7YAT000000000000000011","grant":{"record_b64url":"x"}}),
                "flow_install.secrets[0].grant.payload_b64url: expected a string",
            ),
            (
                json!({"request_id":"not-a-ulid","grant":grant(0x31, 10_000)}),
                "flow_install.secrets[0].request_id: expected a ULID",
            ),
            (
                json!({"request_id":"01HF7YAT000000000000000011","grant":grant(0x31, 10_000),"x":1}),
                "flow_install.secrets[0]: unknown member",
            ),
        ] {
            let refusal = FlowInstallSecrets::decode(&body(json!([entry])))
                .err()
                .unwrap();
            assert_eq!(refusal.code, "elicitation_invalid_request");
            assert_eq!(refusal.message, message);
        }
    }
}
