//! Vault approvals bound to one installed flow version, not to an agent scope.

use std::collections::HashSet;

use cingulate_grant::secret_use as secret_scope;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

use crate::{
    lowercase_hex,
    secret_use::{
        parse_statement, present_string, statement_version_ok, StatementRule, StatementValidation,
    },
    Refusal, SecretUse, SecretUseAnswer,
};

const USE_V2: &str = "ck-secret-use-statement/v2";
const FLOW_V2: &str = "ck-secret-flow-statement/v2";
const USE_V3: &str = "ck-secret-use-statement/v3";
const FLOW_V3: &str = "ck-secret-flow-statement/v3";
const CREDENTIAL_V1: &str = "ck-secret-flow-credential-statement/v1";
const CONNECT_V1: &str = "ck-secret-flow-connect-statement/v1";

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
    fn validate_shape(&self) -> Result<bool, Refusal> {
        match (&self.secret, &self.credential, &self.connect) {
            (None, Some(_), None) if self.v == CREDENTIAL_V1 => self.validate_entry_shape(),
            (None, None, Some(_)) if self.v == CONNECT_V1 => self.validate_entry_shape(),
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

pub struct FlowInstallSecrets {
    pub identity: FlowIdentity,
    pub approvals: SecretUse,
    pub requires_entry_statements: bool,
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
        let approvals = SecretUse {
            items: serde_json::from_value(secrets.clone())
                .map_err(|_| invalid().reason("request_shape"))?,
        };
        let mut result = Self {
            identity,
            approvals,
            requires_entry_statements: false,
        };
        result.requires_entry_statements = result.validate_statements(validation)?.1;
        Ok(Some(result))
    }

    fn validate_statements(&self, validation: StatementValidation) -> Result<(i64, bool), Refusal> {
        if !(1..=16).contains(&self.approvals.items.len()) {
            return Err(invalid().reason("request_shape"));
        }
        let mut seen = HashSet::new();
        // The asking computer of the first statement; every later statement
        // must name the same one, or all must omit it.
        let mut asking: Option<Option<String>> = None;
        // One home vault holds the account's flow grants and agent secrets.
        let mut member: Option<String> = None;
        let mut requires_entry_statements = false;
        self.approvals
            .items
            .iter()
            .enumerate()
            .map(|(index, item)| {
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
            .map(|earliest| (earliest, requires_entry_statements))
    }

    pub fn expires_at_ms(&self) -> Result<i64, Refusal> {
        self.validate_statements(StatementValidation::Filing)
            .map(|(expiry, _)| expiry)
    }

    pub fn answer(
        &self,
        choice: &str,
        device: Option<&str>,
        encoded: Option<&str>,
    ) -> Result<SecretUseAnswer, Refusal> {
        self.approvals.answer_items(
            choice,
            device,
            encoded,
            &vec![vec!["version".into()]; self.approvals.items.len()],
            true,
        )
    }
}
