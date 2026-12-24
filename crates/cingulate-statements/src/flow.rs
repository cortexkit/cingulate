//! Statements for an automation. They name one installed version of it instead
//! of a Fonso.

use cingulate_grant::secret_use::StatementRule;
use serde::Deserialize;
use serde_json::Value;

use crate::{
    common::{
        asking_fits, lowercase_hex, members, present, ulid, Destination, Duration, Secret,
        WrittenUse, MAX_SAFE_INTEGER,
    },
    statement::{Read, Version},
    Body, StatementError,
};

/// The installed automation an approval is for. The approval ends when any of
/// these changes.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct FlowIdentity {
    pub flow_id: String,
    pub version: u64,
    /// Lowercase hex digest of the automation's code.
    pub code_hash: String,
    pub install_id: String,
}

/// An automation asks to use a saved secret (`ck-secret-flow-statement/v1` to
/// `v3`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FlowSecret {
    /// The number after `/v`: 2 is a request forwarded from another computer, 3
    /// carries several hosts or origins.
    pub version: u8,
    pub request_id: String,
    /// The computer whose vault serves the request.
    pub member_id: String,
    /// The paired computer the automation runs on, if not the vault's own.
    pub asking_member_id: Option<String>,
    pub flow: FlowIdentity,
    pub secret: Secret,
    pub destination: Destination,
    /// Always exactly `Version`.
    pub durations: Vec<Duration>,
    pub request_expires_at_ms: u64,
}

/// An automation asks to use a saved key
/// (`ck-secret-flow-credential-statement/v1` and `v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FlowCredential {
    /// The number after `/v`: 2 is a fleet statement.
    pub version: u8,
    pub request_id: String,
    /// The computer whose vault serves the request.
    pub member_id: String,
    pub flow: FlowIdentity,
    pub credential: Credential,
    pub destination: Destination,
    /// Always exactly `Version`.
    pub durations: Vec<Duration>,
    pub request_expires_at_ms: u64,
}

/// An automation asks to use a connection, such as an account of a service
/// (`ck-secret-flow-connect-statement/v1` and `v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FlowConnection {
    /// The number after `/v`: 2 is a fleet statement.
    pub version: u8,
    pub request_id: String,
    /// The computer whose vault serves the request.
    pub member_id: String,
    pub flow: FlowIdentity,
    pub connection: Connection,
    pub destination: Destination,
    /// Always exactly `Version`.
    pub durations: Vec<Duration>,
    pub request_expires_at_ms: u64,
}

/// A saved key, as the vault names it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Credential {
    pub id: String,
    /// Changes when the key is replaced.
    pub incarnation: String,
    /// The name to show, exactly as the vault wrote it: make control, direction
    /// and zero-width characters visible before drawing it.
    pub name: String,
}

/// A connection, as the vault names it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Connection {
    pub connect_ref: String,
    /// The name to show, exactly as the vault wrote it: make control, direction
    /// and zero-width characters visible before drawing it.
    pub name: String,
    /// The service it connects to; show it with the name, as carefully drawn.
    pub provider: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Members {
    #[serde(rename = "v")]
    _v: String,
    #[serde(default, deserialize_with = "present")]
    mode: Option<String>,
    request_id: String,
    member_id: String,
    #[serde(default, deserialize_with = "present")]
    asking_member_id: Option<String>,
    flow: FlowIdentity,
    #[serde(default, deserialize_with = "present")]
    secret: Option<Secret>,
    #[serde(default, deserialize_with = "present")]
    credential: Option<Credential>,
    #[serde(default, deserialize_with = "present")]
    connect: Option<Connection>,
    r#use: Use,
    durations: Vec<String>,
    request_expires_at_ms: u64,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Use {
    Host {
        host: String,
        // Always present: "" means every path.
        path_prefix: String,
        #[serde(default, deserialize_with = "present")]
        port: Option<u16>,
        location: String,
        methods: Vec<String>,
    },
    Origin {
        origin: String,
    },
    Rules {
        rules: Vec<StatementRule>,
        location: String,
        methods: Vec<String>,
    },
    Origins {
        origins: Vec<String>,
    },
}

impl From<Use> for WrittenUse {
    fn from(written: Use) -> Self {
        match written {
            Use::Host {
                host,
                path_prefix,
                port,
                location,
                methods,
            } => Self::Host {
                rule: StatementRule {
                    host,
                    path_prefix,
                    port,
                },
                location,
                methods: Some(methods),
            },
            Use::Origin { origin } => Self::Origin(origin),
            Use::Rules {
                rules,
                location,
                methods,
            } => Self::Rules {
                rules,
                location,
                methods: Some(methods),
            },
            Use::Origins { origins } => Self::Origins(origins),
        }
    }
}

/// The form every automation's identity has, in statements and beside them.
pub fn flow_identity_ok(flow_id: &str, version: u64, code_hash: &str, install_id: &str) -> bool {
    let printable =
        |s: &str| (1..=256).contains(&s.len()) && s.bytes().all(|b| (0x20..=0x7e).contains(&b));
    printable(flow_id)
        && printable(install_id)
        && (1..=MAX_SAFE_INTEGER).contains(&version)
        && lowercase_hex(code_hash, 64)
}

/// The vault refuses a request whose flow id is the version tag of a statement,
/// so no statement with such an id came from it. It reserves the tags of version
/// 3 for every request with several hosts or origins, and those of version 2 for
/// every forwarded one. A local request of version 1 may use any id.
fn reserved_flow_id(version: u8, forwarded: bool, flow_id: &str) -> bool {
    (version == 3
        && matches!(
            flow_id,
            "ck-secret-use-statement/v3" | "ck-secret-flow-statement/v3"
        ))
        || (forwarded
            && matches!(
                flow_id,
                "ck-secret-use-statement/v2" | "ck-secret-flow-statement/v2"
            ))
}

/// Read an automation's statement whose `v` is known. The second value is the
/// first broken rule among those that don't concern the statement's form; the
/// destination comes last, because a card stored under older rules may break it.
pub(crate) fn read(version: Version, value: &Value) -> Read {
    let form = StatementError::Form;
    let statement: Members = members(value)?;
    let fleet = matches!(version, Version::Credential(2) | Version::Connection(2));
    if statement.mode.as_deref() != fleet.then_some("fleet") {
        return Err(form);
    }
    let written = WrittenUse::from(statement.r#use);
    let durations: Vec<_> = statement
        .durations
        .iter()
        .filter_map(|word| Duration::parse(word))
        .collect();
    let broken = if !ulid(&statement.request_id) {
        Some(StatementError::RequestId)
    } else if !flow_identity_ok(
        &statement.flow.flow_id,
        statement.flow.version,
        &statement.flow.code_hash,
        &statement.flow.install_id,
    ) {
        Some(StatementError::Flow)
    } else if statement.durations != ["version"] {
        Some(StatementError::Durations)
    } else {
        written.check_methods().and_then(|()| written.check()).err()
    };
    let request_id = statement.request_id;
    let member_id = statement.member_id;
    let flow = statement.flow;
    let request_expires_at_ms = statement.request_expires_at_ms;
    let subjects = (statement.secret, statement.credential, statement.connect);
    let body = match (version, subjects) {
        (Version::Flow(version), (Some(secret), None, None)) => {
            let use_fits = if version == 3 {
                !written.is_flat() && written.fits_kind(&secret.kind)
            } else {
                written.is_flat()
            };
            if !use_fits
                || !asking_fits(version, statement.asking_member_id.as_deref(), &member_id)
                || reserved_flow_id(version, statement.asking_member_id.is_some(), &flow.flow_id)
            {
                return Err(form);
            }
            Body::FlowSecret(FlowSecret {
                version,
                request_id,
                member_id,
                asking_member_id: statement.asking_member_id,
                flow,
                secret,
                destination: written.into(),
                durations,
                request_expires_at_ms,
            })
        }
        // Saved keys and connections are asked for on the vault's own computer
        // and name one host or one origin.
        _ if statement.asking_member_id.is_some() || !written.is_flat() => return Err(form),
        (Version::Credential(version), (None, Some(credential), None)) => {
            Body::FlowCredential(FlowCredential {
                version,
                request_id,
                member_id,
                flow,
                credential,
                destination: written.into(),
                durations,
                request_expires_at_ms,
            })
        }
        (Version::Connection(version), (None, None, Some(connection))) => {
            Body::FlowConnection(FlowConnection {
                version,
                request_id,
                member_id,
                flow,
                connection,
                destination: written.into(),
                durations,
                request_expires_at_ms,
            })
        }
        _ => return Err(form),
    };
    Ok((body, broken))
}
