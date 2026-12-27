//! Daemon-attested remote subjects. A remote claim never names a local agent.

use cingulate_decode::{hidden_characters::is_bidi_format, ConsentRequest, Fact, Refusal};
use serde_json::{json, Value};
use subc_protocol::scope::{
    FederatedAttributes, FederatedPeerClass, ParentState, RemoteClaim, ScopeKind, ScopeStamp,
};

use crate::{invalid, Stamp};

pub(crate) fn facts(stamp: &Stamp) -> Result<Option<&FederatedAttributes>, Refusal> {
    let Some(scope) = &stamp.scope else {
        return Ok(None);
    };
    if scope.kind != ScopeKind::Federated {
        if scope.attributes.federated.is_some() {
            return Err(stamp.refuse());
        }
        return Ok(None);
    }
    if scope
        .parent_state
        .is_some_and(|state| state != ParentState::Linked)
    {
        return Err(Refusal::new(
            "elicitation_federated_unlinked",
            "federated scope parent is not linked",
        ));
    }
    let facts = scope
        .attributes
        .federated
        .as_ref()
        .ok_or_else(|| stamp.refuse())?;
    facts.validate().map_err(invalid)?;
    if facts.remote_claim.is_some() && facts.peer_class != FederatedPeerClass::Computer {
        return Err(stamp.refuse());
    }
    // Reject future claim variants until their identity and display rules exist.
    claim_identity(facts.remote_claim.as_ref())?;
    Ok(Some(facts))
}

/// Display-only attribution is deliberately absent from this canonical identity.
pub fn claim_identity(claim: Option<&RemoteClaim>) -> Result<Value, Refusal> {
    Ok(match claim {
        None => Value::Null,
        Some(RemoteClaim::Agent { agent_id, .. }) => json!(["agent", agent_id]),
        Some(RemoteClaim::Run { agent_id, .. }) => json!(["run", agent_id]),
        Some(RemoteClaim::Worker {
            owner_module_id,
            worker_ref,
            ..
        }) => {
            json!(["worker", owner_module_id, worker_ref])
        }
        Some(RemoteClaim::Flow {
            flow_id,
            flow_version,
            flow_install_id,
            flow_code_hash,
            ..
        }) => {
            json!([
                "flow",
                flow_id,
                flow_version,
                flow_install_id,
                flow_code_hash
            ])
        }
        Some(_) => return Err(invalid("unsupported remote claim").reason("remote_claim_invalid")),
    })
}

pub(crate) fn session(facts: &FederatedAttributes) -> Result<String, Refusal> {
    Ok(json!([
        "federated",
        facts.peer_fingerprint,
        facts.pairing_id,
        facts.peer_class,
        claim_identity(facts.remote_claim.as_ref())?
    ])
    .to_string())
}

// Keep the display part separate from identity: remote display names must
// not change who can collect a card or which grant a claim selects.
fn display(claim: Option<&RemoteClaim>) -> Result<(String, Option<String>), Refusal> {
    Ok(match claim {
        Some(RemoteClaim::Agent {
            agent_id,
            agent_name,
            ..
        }) => {
            let agent = named_id(agent_id, agent_name.as_deref());
            (format!("Fonso {agent}"), Some(agent))
        }
        Some(RemoteClaim::Worker {
            on_behalf_of: Some(agent),
            agent_name,
            ..
        }) => {
            let agent = named_id(agent, agent_name.as_deref());
            (
                format!("a worker for Fonso {agent}"),
                Some(format!("worker for {agent}")),
            )
        }
        Some(RemoteClaim::Worker { .. }) => ("one of its workers".into(), Some("worker".into())),
        Some(RemoteClaim::Flow {
            flow_id,
            flow_version,
            flow_name,
            ..
        }) => match plain_name(flow_name.as_deref()) {
            Some(name) => (
                format!("automation “{name}” ({flow_id}) (version {flow_version})"),
                Some(format!("automation “{name}” ({flow_id}) v{flow_version}")),
            ),
            None => (
                format!("automation “{flow_id}” (version {flow_version})"),
                Some(format!("automation {flow_id} v{flow_version}")),
            ),
        },
        Some(RemoteClaim::Run {
            agent_id,
            agent_name,
            ..
        }) => (
            format!(
                "a run for Fonso {}",
                named_id(agent_id, agent_name.as_deref())
            ),
            None,
        ),
        None => (String::new(), Some("any program".into())),
        Some(_) => return Err(invalid("unsupported remote claim").reason("remote_claim_invalid")),
    })
}

fn plain_name(name: Option<&str>) -> Option<&str> {
    name.filter(|name| {
        (1..=80).contains(&name.chars().count())
            // Keep accepting U+2028/U+2029 here as before: the documented rule
            // for remote names refuses controls and bidi marks only.
            && !name.chars().any(|ch| ch.is_control() || is_bidi_format(ch))
    })
}

fn named_id(id: &str, name: Option<&str>) -> String {
    plain_name(name).map_or_else(|| id.to_owned(), |name| format!("“{name}” ({id})"))
}

/// Recheck names even on typed stamps: programmatically constructed claims can
/// bypass protocol decoding. Invalid display text must not enter stored cards.
pub(crate) fn display_facts(facts: &FederatedAttributes) -> FederatedAttributes {
    let mut facts = facts.clone();
    let name = match facts.remote_claim.as_mut() {
        Some(RemoteClaim::Agent { agent_name, .. })
        | Some(RemoteClaim::Run { agent_name, .. })
        | Some(RemoteClaim::Worker { agent_name, .. }) => Some(agent_name),
        Some(RemoteClaim::Flow { flow_name, .. }) => Some(flow_name),
        _ => None,
    };
    if let Some(name) = name {
        if plain_name(name.as_deref()).is_none() {
            *name = None;
        }
    }
    facts
}

/// The permissions label is display only and never a matching credential.
/// Runs have no standing-grant label.
pub fn holder_label(facts: &FederatedAttributes, selector: &str) -> Option<String> {
    if matches!(facts.remote_claim, Some(RemoteClaim::Run { .. })) {
        return None;
    }
    let suffix = match selector {
        "all_claims" => "everything on it".to_owned(),
        "claimless" if facts.remote_claim.is_none() => "any program".to_owned(),
        "exact_claim" if facts.remote_claim.is_some() => {
            display(facts.remote_claim.as_ref()).ok()?.1?
        }
        _ => return None,
    };
    Some(
        format!("{} · {suffix}", facts.peer_name)
            .chars()
            .take(80)
            .collect(),
    )
}

/// Compare a holder's selector and identity only. Providers must additionally
/// check base-scope liveness and serialize grant application with revocation.
/// Missing/unknown selectors and run claims never select standing authority.
pub fn holder_selects(holder: &Value, scope: Option<&ScopeStamp>) -> bool {
    let Some(scope) = scope.filter(|scope| scope.kind == ScopeKind::Federated) else {
        return false;
    };
    let stamp = Stamp {
        scope: Some(scope.clone()),
        ..Stamp::default()
    };
    let Ok(Some(facts)) = facts(&stamp) else {
        return false;
    };
    if holder["kind"] != "federated"
        || holder["peer_fingerprint"] != facts.peer_fingerprint
        || holder["pairing_id"] != facts.pairing_id
        || holder["peer_class"] != json!(facts.peer_class)
        || matches!(facts.remote_claim, Some(RemoteClaim::Run { .. }))
    {
        return false;
    }
    match holder["selector"].as_str() {
        Some("claimless") => holder.get("claim").is_none() && facts.remote_claim.is_none(),
        Some("all_claims") => holder.get("claim").is_none(),
        Some("exact_claim") => {
            let Some(remote) = facts.remote_claim.as_ref() else {
                return false;
            };
            let Some(claim) = holder
                .get("claim")
                .and_then(|claim| serde_json::from_value::<RemoteClaim>(claim.clone()).ok())
            else {
                return false;
            };
            claim.validate().is_ok()
                && !matches!(claim, RemoteClaim::Run { .. })
                && claim_identity(Some(&claim)).ok() == claim_identity(Some(remote)).ok()
        }
        _ => false,
    }
}

fn one_grant() -> Refusal {
    invalid("a run card requires exactly one grant choice").reason("grant_choices_invalid")
}

pub(crate) fn prepare(
    facts: &FederatedAttributes,
    request: &mut ConsentRequest,
) -> Result<(), Refusal> {
    if request.kind != "consent" {
        return Err(invalid("federated requesters may raise only consent cards")
            .reason("federated_kind_invalid"));
    }
    let (subject, _) = display(facts.remote_claim.as_ref())?;
    let name = &facts.peer_name;
    let action = request.prompt.trim();
    // The filed words describe only the action, not the computer and the claim
    // from the route that the person must see beside it.
    request.words = None;
    request.prompt = if facts.remote_claim.is_none() {
        format!("A program on “{name}” (no Fonso named) wants to {action}")
    } else {
        format!("“{name}” says {subject} wants to {action}")
    };
    request.facts.insert(
        0,
        Fact {
            label: "Paired computer".into(),
            value: format!("“{name}” is paired with this computer."),
        },
    );
    if matches!(facts.remote_claim, Some(RemoteClaim::Run { .. })) {
        request.prompt.push_str(" (this time only)");
        // The label below names the one choice that allows something, so no other
        // choice may allow anything, whatever its effect is called.
        let mut allowing = request
            .options
            .iter_mut()
            .filter(|option| option.effect != "decline");
        let (Some(grant), None) = (allowing.next(), allowing.next()) else {
            return Err(one_grant());
        };
        if grant.effect != "grant" {
            return Err(one_grant());
        }
        grant.label = "Allow this time".into();
        grant.detail = None;
        request.single_use = Some(true);
        request.duration = None;
    }
    Ok(())
}

#[cfg(test)]
mod plain_name_tests {
    use super::plain_name;

    #[test]
    fn remote_display_names_keep_their_existing_character_rule() {
        // This list refuses controls and bidi marks, and keeps line and
        // paragraph separators that the strict name set refuses.
        for kept in ["Sage", "שלום", "a\u{2028}b", "a\u{2029}b", "a\u{200b}b"] {
            assert_eq!(plain_name(Some(kept)), Some(kept), "{kept:?}");
        }
        for refused in [
            "bad\nname",
            "bad\u{7f}name",
            "a\u{061c}b",
            "a\u{200e}b",
            "a\u{202e}b",
            "a\u{2069}b",
        ] {
            assert_eq!(plain_name(Some(refused)), None, "{refused:?}");
        }
        assert_eq!(plain_name(None), None);
        assert_eq!(plain_name(Some("")), None);
        assert_eq!(plain_name(Some(&"a".repeat(81))), None);
    }
}
