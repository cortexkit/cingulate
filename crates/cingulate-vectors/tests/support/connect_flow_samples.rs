use serde_json::Value;

pub fn source(tagged: bool) -> Value {
    let bytes = if tagged {
        include_str!("../inputs/connect-flow-v2.1/cases.json")
    } else {
        include_str!("../inputs/connect-flow-v2-pretag/cases.json")
    };
    serde_json::from_str(bytes).unwrap()
}

/// Select the request/reply pairs consumed by the Approvals replay. The full
/// recording includes Vault-only setup and approval calls, and the bound-key
/// case opens a connection before asking to use the resulting credential.
pub fn requests<'a>(source: &'a Value, case: &str) -> Vec<&'a Value> {
    if let Some(cases) = source["cases"].as_array() {
        cases
            .iter()
            .find(|value| value["case"] == case)
            .unwrap_or_else(|| panic!("missing Vault case {case}"))["calls"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|call| call["method"] == "secret.request_flow_approval")
            .filter(|call| {
                case != "fleet-bound-credential-v2-granted"
                    || call["statement"]["v"] == "ck-secret-flow-credential-statement/v2"
            })
            .collect()
    } else {
        source[case].as_array().unwrap().iter().collect()
    }
}
