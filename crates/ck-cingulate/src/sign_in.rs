//! Who may file a card with a button that opens a service's sign-in again.

use cingulate_decode::{sign_in::FIELD, Refusal};
use serde_json::Value;

use crate::Stamp;

pub(crate) const CAPABILITY: &str = "consent-sign-in/v1";
/// Capability declaring that `sign_in` also accepts the `google-workspace` and
/// `slack` forms beside `mcp`.
pub(crate) const CAPABILITY_V2: &str = "consent-sign-in/v2";

/// Capability declaring that a card with `sign_in` takes `asked_by`.
pub(crate) const ASKED_BY_CAPABILITY: &str = "consent-sign-in-asked-by/v1";

/// The module that runs the services behind plugins, so the only one that learns
/// that a sign-in lacks a permission.
const REQUESTER: &str = "reserved:plexus";

/// Admit a filing with `sign_in` only from the module's own route.
///
/// `dedup_key` and `consent.withdraw` count per owner, and an agent's scope is
/// an owner of its own. On such a route one service would get a card per agent,
/// and none of them could be closed for the others when the access is there.
pub(crate) fn admit(stamp: &Stamp, params: &Value) -> Result<(), Refusal> {
    if params.get(FIELD).is_none() {
        return Ok(());
    }
    if stamp.label() != REQUESTER {
        return Err(Refusal::new(
            "elicitation_requester_refused",
            format!("requester {} may not file sign_in", stamp.label()),
        ));
    }
    if off_own_route(stamp) {
        return Err(Refusal::new(
            "elicitation_requester_refused",
            "file a card with sign_in from the module's own route, without an agent's scope",
        ));
    }
    Ok(())
}

/// Whether a route carries a session scope or a carried agent instead of being
/// the module's own route. Shared with other module-level cards so both refuse
/// the same routes.
pub(crate) fn off_own_route(stamp: &Stamp) -> bool {
    stamp.scope.is_some() || !stamp.carried_agent_id.is_empty()
}
