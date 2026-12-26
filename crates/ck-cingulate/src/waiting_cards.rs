//! `consent.open_cards`: whether cards still wait for the person. Agent Coordination
//! rings for the cards of every module, and `consent.get` answers only about a
//! module's own. After a time offline it asks here before it rings for an old one.
use std::collections::BTreeSet;

use cingulate_decode::Refusal;
use cingulate_store::PREFRONTAL_PRINCIPAL;
use serde_json::{json, Value};

use crate::{invalid, settings, Handler, Reply, Stamp};

pub(super) const QUERY: &str = "consent.open_cards";
pub(super) const CAPABILITY: &str = "consent-open-cards/v1";

const MAX_ASKED: usize = 64;
const MAX_ID_CHARS: usize = 128;

fn asked(params: &Value) -> Result<Vec<&str>, Refusal> {
    let refuse = |message: &str| invalid(message).reason("param_type");
    let members = params
        .as_object()
        .ok_or_else(|| refuse("params must be an object"))?;
    if members.keys().any(|member| member != "ids") {
        return Err(refuse("consent.open_cards takes only ids"));
    }
    let ids: Option<Vec<&str>> = members
        .get("ids")
        .and_then(Value::as_array)
        .and_then(|ids| ids.iter().map(Value::as_str).collect());
    ids.filter(|ids| {
        (1..=MAX_ASKED).contains(&ids.len())
            && ids.iter().collect::<BTreeSet<_>>().len() == ids.len()
            && ids
                .iter()
                .all(|id| (1..=MAX_ID_CHARS).contains(&id.chars().count()))
    })
    .ok_or_else(|| refuse("ids must be 1 to 64 different strings of 1 to 128 characters each"))
}

impl Handler {
    pub(super) async fn waiting_cards(&self, stamp: &Stamp, params: &Value) -> Reply {
        settings::admit_query(stamp)?;
        if stamp.label() != PREFRONTAL_PRINCIPAL {
            return Err(stamp.refuse());
        }
        let ids = asked(params)?;
        self.available()?;
        let now_ms = self.inner.options.clock.now_ms();
        let waiting = self
            .with_store(|store| store.waiting_cards(&ids, now_ms))
            .await?;
        let open: Vec<Value> = waiting
            .into_iter()
            .map(|card| {
                let mut open = json!({"id": card.elicitation_id});
                if let Some(expiry) = card.expires_at_ms {
                    open["expires_at_ms"] = json!(expiry);
                }
                if card.round > 0 {
                    open["round"] = json!(card.round);
                }
                open
            })
            .collect();
        Ok(json!({ "open": open }))
    }
}
