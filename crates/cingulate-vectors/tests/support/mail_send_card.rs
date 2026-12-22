use async_trait::async_trait;
use ck_cingulate::{ResolvedAgent, Resolver, Stamp};
use serde_json::{json, Value};

use crate::support::Fixture;

/// Display name for the stamped `agent-alf` on the local send-card corpora. The
/// phone header is this name plus " asks"; the agent id stays the synthetic stamp id.
pub struct CedarResolver;

#[async_trait]
impl Resolver for CedarResolver {
    async fn resolve(&self, agent: &str) -> Result<Option<ResolvedAgent>, String> {
        assert_eq!(agent, "agent-alf");
        Ok(Some(ResolvedAgent {
            name: Some("Cedar".into()),
            retired: false,
        }))
    }
}

pub async fn capture(
    f: &Fixture,
    route: &str,
    stamp: &Stamp,
    method: &str,
    params: Value,
) -> Value {
    let reply = match f.call(stamp, method, params.clone()).await {
        Ok(result) => json!({"result": result}),
        Err(error) => json!({"error": error}),
    };
    json!({"route": route, "method": method, "params": params, "reply": reply})
}

pub fn result(case: &Value) -> &Value {
    case["reply"]
        .get("result")
        .unwrap_or_else(|| panic!("{case}"))
}

pub fn pretty(value: &Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec_pretty(value).unwrap();
    bytes.push(b'\n');
    bytes
}
