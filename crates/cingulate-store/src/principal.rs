/// Both daemon module ids identify prefrontal during and after the fleet rename.
pub fn is_prefrontal_module(id: &str) -> bool {
    matches!(id, "prefrontal" | "prefrontal-core")
}

/// Match only reserved route labels, including labels retained in stored rows.
pub fn is_prefrontal_principal(label: &str) -> bool {
    label
        .strip_prefix("reserved:")
        .is_some_and(is_prefrontal_module)
}

/// The Credential Vault. It files on a route of its own, which belongs to no chat.
pub const VAULT: &str = "reserved:claustrum";

/// The names that people read for the callers that may file a card, on the card
/// (`requesterName`) and in its notice. Both module ids of prefrontal have the one
/// name.
pub const REQUESTER_NAMES: [(&str, &str); 12] = [
    ("reserved:callosum", "This computer's settings"),
    ("reserved:cerebellum", "Browser and Computer Use"),
    (VAULT, "Credential Vault"),
    ("reserved:plexus", "Service Connections"),
    ("reserved:broca", "Model Runner"),
    ("reserved:entorhinal", "Fonsos and Projects"),
    ("reserved:colliculus", "Voice and Media"),
    ("reserved:astrocyte", "Spending Tracker"),
    ("reserved:engram", "Backup and Restore"),
    ("reserved:basal", "Automations"),
    ("reserved:prefrontal", "Agent Coordination"),
    ("reserved:aft", "Agent Foundational Toolkit"),
];

/// The name that people read for a caller, or `None` for one without a name, such
/// as a plain local program (`direct`).
pub fn requester_name(principal: &str) -> Option<&'static str> {
    let principal = if is_prefrontal_principal(principal) {
        "reserved:prefrontal"
    } else {
        principal
    };
    REQUESTER_NAMES
        .iter()
        .find(|(id, _)| *id == principal)
        .map(|(_, name)| *name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefrontal_aliases_require_exact_reserved_labels() {
        for id in ["prefrontal", "prefrontal-core"] {
            assert!(is_prefrontal_module(id));
            assert!(is_prefrontal_principal(&format!("reserved:{id}")));
            assert!(!is_prefrontal_principal(id));
        }
        for label in [
            "direct",
            "reserved:aft",
            "reserved:prefrontal-extra",
            "program:prefrontal",
        ] {
            assert!(!is_prefrontal_principal(label));
            assert!(!is_prefrontal_module(label));
        }
    }
}
