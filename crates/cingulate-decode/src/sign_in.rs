//! The button on a card that opens a service's sign-in again.
//!
//! A service behind a plugin can refuse a call because the saved sign-in lacks
//! a permission. The card about it carries what the vault needs to start that
//! sign-in once more. Pressing the button isn't an answer, so nothing on such a
//! card may allow anything: every option has to be a decline.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use url::Url;

use crate::Refusal;

/// The filing member that carries the button.
pub const FIELD: &str = "sign_in";
/// The filing member that names the agent beside the button.
pub const ASKED_BY: &str = "asked_by";
/// Longest button label, counted in Unicode scalar values.
pub const LABEL_MAX_CHARS: usize = 64;
pub const PROVIDER: &str = "mcp";
pub const PROVIDER_GOOGLE_WORKSPACE: &str = "google-workspace";
pub const PROVIDER_SLACK: &str = "slack";
pub const ID_PREFIX: &str = "oauth:mcp:";
pub const ID_MAX_BYTES: usize = 200;
pub const RESOURCE_MAX_BYTES: usize = 2_048;
pub const MAX_SCOPES: usize = 512;
/// Scope count limit for `google-workspace` and `slack`, whose address the vault
/// already knows; the vault takes no more scopes for them.
pub const VAULT_MAX_SCOPES: usize = 64;
pub const SCOPE_MAX_BYTES: usize = 256;
/// Bound on the scopes of one card together.
pub const SCOPES_MAX_BYTES: usize = 16_384;

const MEMBERS: [&str; 5] = ["label", "provider", "id", "resource", "scopes"];
const VAULT_MEMBERS: [&str; 4] = ["label", "provider", "id", "scopes"];
const SHAPE: &str =
    "sign_in must be an object with exactly label, provider, id, resource and scopes";
const SHAPE_BOTH: &str =
    "sign_in must be an object with exactly label, provider, id and scopes, plus resource for mcp";

/// Members that make no sense beside the button: picks and checks belong to a
/// choice that allows something, a temporary preview to a content that gets
/// approved, and `applies_to` to a permission that is saved.
const EXCLUDED: [&str; 7] = [
    "card_picks",
    "picks_digest",
    "transient_preview",
    "preview_digest",
    "require_presence",
    "everyday",
    "applies_to",
];

/// What the vault needs to open the sign-in again. Approvals checks and serves
/// it and never acts on it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignIn {
    pub label: String,
    pub provider: String,
    pub id: String,
    /// Where an `mcp` sign-in lives. Omitted for `google-workspace` and `slack`,
    /// whose address the vault knows itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// In the filer's order.
    pub scopes: Vec<String>,
}

/// The agent whose call met the missing permission.
///
/// The card belongs to the module and is about the sign-in that all agents
/// share. So this says only whose name and picture stand on it: no right, no
/// owner and no notice follows from it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AskedBy {
    pub agent_id: String,
}

/// Check the button on the raw filing, before other decoding removes members
/// that may not stand beside it. Refusals name the member and never quote it.
pub(crate) fn validate_fields(body: &Value) -> Result<(), Refusal> {
    let Some(value) = body.get(FIELD) else {
        // On any other card, the daemon's own word says who asks.
        return if body.get(ASKED_BY).is_some() {
            Err(invalid("asked_by is only for a card with sign_in"))
        } else {
            Ok(())
        };
    };
    if body.get("kind").and_then(Value::as_str) != Some("consent") {
        return Err(invalid("sign_in requires consent kind"));
    }
    for member in EXCLUDED {
        if body.get(member).is_some() {
            return Err(invalid(format!("sign_in cannot be combined with {member}")));
        }
    }
    for option in body
        .get("options")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if option.get("require_presence").is_some() {
            return Err(invalid(
                "sign_in cannot be combined with options[].require_presence",
            ));
        }
        if option.get("effect").and_then(Value::as_str) != Some("decline") {
            return Err(invalid(
                "sign_in requires every options[].effect to be decline",
            ));
        }
    }
    if let Some(asked_by) = body.get(ASKED_BY) {
        validate_asked_by(asked_by)?;
    }
    validate(value)
}

fn validate_asked_by(value: &Value) -> Result<(), Refusal> {
    let agent_id = value
        .as_object()
        .filter(|object| object.len() == 1)
        .and_then(|object| object.get("agent_id")?.as_str())
        .ok_or_else(|| invalid("asked_by must be an object with exactly agent_id, a string"))?;
    if valid_agent_id(agent_id) {
        Ok(())
    } else {
        Err(invalid(
            "asked_by.agent_id must be 1 to 128 letters, digits, _ or -",
        ))
    }
}

pub(crate) fn valid_agent_id(agent_id: &str) -> bool {
    (1..=128).contains(&agent_id.len())
        && agent_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
}

fn validate(value: &Value) -> Result<(), Refusal> {
    let Some(object) = value.as_object() else {
        return Err(invalid(SHAPE));
    };
    match object.get("provider").and_then(Value::as_str) {
        Some(provider @ (PROVIDER_GOOGLE_WORKSPACE | PROVIDER_SLACK)) => {
            validate_vault_sign_in(object, provider)
        }
        _ => validate_mcp_sign_in(object),
    }
}

fn validate_mcp_sign_in(object: &Map<String, Value>) -> Result<(), Refusal> {
    if object.len() != MEMBERS.len() || !MEMBERS.iter().all(|member| object.contains_key(*member)) {
        return Err(invalid(SHAPE));
    }
    let text = |member: &str| object[member].as_str();

    validate_label(text("label"))?;
    if text("provider") != Some(PROVIDER) {
        return Err(invalid("sign_in.provider must be mcp"));
    }
    if !text("id").is_some_and(|id| {
        id.len() <= ID_MAX_BYTES
            && id.starts_with(ID_PREFIX)
            && id.bytes().all(|byte| byte.is_ascii_graphic())
    }) {
        return Err(invalid(
            "sign_in.id must start with oauth:mcp: and be at most 200 printable ASCII characters without space",
        ));
    }
    if !text("resource").is_some_and(is_resource) {
        return Err(invalid(
            "sign_in.resource must be an absolute https URL with a host, at most 2048 printable ASCII characters, without user info or fragment",
        ));
    }
    validate_scopes(&object["scopes"], MAX_SCOPES)
}

/// `google-workspace` and `slack`: the vault already knows the address of these
/// sign-ins, so `resource` must be left out and `id` names one of them.
fn validate_vault_sign_in(object: &Map<String, Value>, provider: &str) -> Result<(), Refusal> {
    if object.contains_key("resource") {
        return Err(invalid("sign_in.resource is only for provider mcp"));
    }
    if object.len() != VAULT_MEMBERS.len()
        || !VAULT_MEMBERS
            .iter()
            .all(|member| object.contains_key(*member))
    {
        return Err(invalid(SHAPE_BOTH));
    }
    let text = |member: &str| object[member].as_str();

    validate_label(text("label"))?;
    let prefix = format!("oauth:{provider}");
    if !text("id").is_some_and(|id| is_vault_id(id, &prefix)) {
        return Err(invalid(format!(
            "sign_in.id must be {prefix} or {prefix}:<label> with a nonempty label, at most 200 printable ASCII characters without space"
        )));
    }
    validate_scopes(&object["scopes"], VAULT_MAX_SCOPES)
}

fn is_vault_id(id: &str, prefix: &str) -> bool {
    id.len() <= ID_MAX_BYTES
        && id.bytes().all(|byte| byte.is_ascii_graphic())
        && id.strip_prefix(prefix).is_some_and(|rest| {
            rest.is_empty()
                || rest
                    .strip_prefix(':')
                    .is_some_and(|label| !label.is_empty())
        })
}

fn validate_label(label: Option<&str>) -> Result<(), Refusal> {
    // The same rules as for an option's label, with a shorter limit.
    if !label.is_some_and(|label| {
        !label.trim().is_empty()
            && label.chars().count() <= LABEL_MAX_CHARS
            && !label.chars().any(char::is_control)
    }) {
        return Err(invalid(
            "sign_in.label must be 1 to 64 characters, nonblank and without control characters",
        ));
    }
    Ok(())
}

/// Whether the text is an absolute `https` URL that every parser reads alike.
///
/// The parser follows the browsers' rules, which repair what RFC 3986 doesn't
/// allow: spaces are cut off, a backslash counts as a slash, missing or extra
/// slashes before the host are accepted, and an empty user name disappears. The
/// vault could read such a text as another host, so it is refused here.
fn is_resource(resource: &str) -> bool {
    if resource.len() > RESOURCE_MAX_BYTES
        || !resource
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'\\')
    {
        return false;
    }
    let Some((scheme, rest)) = resource.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    !authority.is_empty()
        && !authority.contains('@')
        && scheme.eq_ignore_ascii_case("https")
        && Url::parse(resource)
            .is_ok_and(|url| url.scheme() == "https" && url.has_host() && url.fragment().is_none())
}

fn validate_scopes(value: &Value, max: usize) -> Result<(), Refusal> {
    let scopes = value
        .as_array()
        .filter(|scopes| (1..=max).contains(&scopes.len()))
        .ok_or_else(|| {
            invalid(format!(
                "sign_in.scopes must be an array of 1 to {max} strings"
            ))
        })?;
    let mut seen = HashSet::new();
    let mut bytes = 0;
    for scope in scopes {
        let scope = scope
            .as_str()
            .filter(|scope| {
                (1..=SCOPE_MAX_BYTES).contains(&scope.len()) && scope.bytes().all(is_scope_byte)
            })
            .ok_or_else(|| {
                invalid(
                    "sign_in.scopes entries must be 1 to 256 characters of RFC 6749's scope-token",
                )
            })?;
        if !seen.insert(scope) {
            return Err(invalid("sign_in.scopes entries must be different"));
        }
        bytes += scope.len();
    }
    if bytes > SCOPES_MAX_BYTES {
        return Err(invalid(
            "sign_in.scopes must be at most 16384 bytes together",
        ));
    }
    Ok(())
}

/// `NQCHAR` of RFC 6749: printable ASCII without space, quote and backslash.
fn is_scope_byte(byte: u8) -> bool {
    matches!(byte, 0x21 | 0x23..=0x5b | 0x5d..=0x7e)
}

fn invalid(message: impl Into<String>) -> Refusal {
    Refusal::new("elicitation_invalid_request", message).reason("sign_in_invalid")
}
