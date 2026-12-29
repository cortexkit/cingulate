pub const PREFRONTAL_MODULE: &str = "prefrontal";
pub const PREFRONTAL_PRINCIPAL: &str = "reserved:prefrontal";

/// The Credential Vault. It files on a route of its own, which belongs to no chat.
pub const VAULT: &str = "reserved:claustrum";

/// The names that people read for the callers that may file a card, on the card
/// (`requesterName`) and in its notice.
pub const REQUESTER_NAMES: [(&str, &str); 12] = [
    ("reserved:callosum", "CortexKit settings"),
    ("reserved:cerebellum", "Browser and Computer Use"),
    (VAULT, "Credential Vault"),
    ("reserved:plexus", "Service Connections"),
    ("reserved:broca", "Model Runner"),
    ("reserved:entorhinal", "Fonsos and Projects"),
    ("reserved:colliculus", "Voice and Media"),
    ("reserved:astrocyte", "Spending Tracker"),
    ("reserved:engram", "Backup and Restore"),
    ("reserved:basal", "Automations"),
    (PREFRONTAL_PRINCIPAL, "Agent Coordination"),
    ("reserved:aft", "Agent Foundational Toolkit"),
];

/// The name that people read for the caller that filed a card of `kind`. Settings cards
/// come through Connected Devices, but the question is about the settings. A phone or
/// another computer shows the card too, so the name can't say "this computer".
pub fn card_requester_name(principal: &str, kind: &str) -> Option<&'static str> {
    if principal == "reserved:callosum" && kind != "config_plan" {
        return Some("Connected Devices");
    }
    requester_name(principal)
}

/// The name that people read for a caller, or `None` for one without a name, such
/// as a plain local program (`direct`).
pub fn requester_name(principal: &str) -> Option<&'static str> {
    REQUESTER_NAMES
        .iter()
        .find(|(id, _)| *id == principal)
        .map(|(_, name)| *name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requester_name_requires_the_exact_reserved_label() {
        assert_eq!(
            requester_name(PREFRONTAL_PRINCIPAL),
            Some("Agent Coordination")
        );
        for label in [
            "direct",
            "prefrontal",
            "reserved:prefrontal-core",
            "reserved:prefrontal-extra",
            "program:prefrontal",
        ] {
            assert_eq!(requester_name(label), None, "{label}");
        }
    }
}
