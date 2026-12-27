//! What a module may do on its own route with the cards it filed for its sessions.
use serde_json::Value;

use crate::{invalid, sign_in::off_own_route, Refusal, Stamp};

pub(crate) const CAPABILITY: &str = "consent-own-cards/v1";

/// The module itself, without a session or an agent. A plain local program and the
/// route of phones and paired computers are no such module.
pub(super) fn on_own_route(stamp: &Stamp) -> bool {
    let label = stamp.label();
    label.starts_with("reserved:") && label != "reserved:callosum" && !off_own_route(stamp)
}

/// Whether this call is for the answers to all cards of the module.
pub(crate) fn all_scopes(stamp: &Stamp, params: &Value) -> Result<bool, Refusal> {
    match params.get("all_scopes") {
        None => Ok(false),
        Some(Value::Bool(true)) if on_own_route(stamp) => Ok(true),
        Some(Value::Bool(true)) => Err(Refusal::new(
            "elicitation_requester_refused",
            "all_scopes needs the module's own route, without an agent's scope",
        )),
        Some(_) => Err(invalid("all_scopes must be true or omitted")),
    }
}

/// Whether the module may use this method on a card with this owner.
pub(crate) fn may_act(stamp: &Stamp, method: &str, owner: &str) -> bool {
    matches!(
        method,
        "consent.get" | "consent.withdraw" | "consent.detach" | "consent.report_execution"
    ) && on_own_route(stamp)
        && serde_json::from_str::<(String, String)>(owner)
            .is_ok_and(|(module, _)| module == stamp.label())
}
