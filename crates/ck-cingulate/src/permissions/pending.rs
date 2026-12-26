//! Removals that a permission's holder hasn't confirmed yet, and which rows of
//! the Permissions page they will end.
use std::collections::BTreeMap;

use cingulate_store::UnconfirmedRevoke;
use serde_json::{json, Map, Value};

#[derive(Default)]
pub(crate) struct PendingRevokes(BTreeMap<String, Vec<UnconfirmedRevoke>>);

impl PendingRevokes {
    pub(super) fn new(revokes: Vec<UnconfirmedRevoke>) -> Self {
        let mut by_module = BTreeMap::<_, Vec<_>>::new();
        for revoke in revokes {
            let module = revoke.event.module.clone();
            by_module.entry(module).or_default().push(revoke);
        }
        Self(by_module)
    }

    /// Set `revoke_pending` on a row that an unconfirmed removal will end, and
    /// take it off every other row.
    pub(crate) fn mark(&self, module: &str, row: &mut Value) {
        let Some(fields) = row.as_object_mut() else {
            return;
        };
        fields.remove("revoke_pending");
        let requested_at_ms = self
            .0
            .get(module)
            .into_iter()
            .flatten()
            .filter(|revoke| ends(revoke, fields))
            // The event of a permission dated ahead carries that later time.
            .map(|revoke| {
                revoke
                    .event
                    .requested_at_ms
                    .min(revoke.last_requested_at_ms)
            })
            .max();
        if let Some(at) = requested_at_ms {
            fields.insert("revoke_pending".into(), json!({"requested_at_ms":at}));
        }
    }
}

/// Whether the person already asked for the removal that ends this permission, and
/// its holder hasn't confirmed it. Removing it on all computers asks for more than
/// an earlier removal on this one.
pub(super) fn asked_before(
    revokes: &[UnconfirmedRevoke],
    row: Option<&Value>,
    all_computers: bool,
) -> bool {
    revokes
        .iter()
        .filter(|revoke| !all_computers || revoke.event.fleet.is_some())
        .any(|revoke| {
            row.and_then(Value::as_object)
                .is_none_or(|row| ends(revoke, row))
        })
}

/// Whether the holder will remove this row when the revoke reaches it.
fn ends(revoke: &UnconfirmedRevoke, row: &Map<String, Value>) -> bool {
    if row.get("id").and_then(Value::as_str) != Some(revoke.event.grant_id.as_str()) {
        return false;
    }
    match &revoke.event.fleet {
        Some(fleet) => row.get("fleet").is_some_and(|row| {
            row["grant_id"] == fleet.grant_id && row["row_key"] == fleet.row_key
        }),
        // The id may have been used again since: a holder keeps a permission
        // that was given after the person last asked to remove it. The event says
        // up to when it counts, also for one given while the clock was ahead.
        None => row
            .get("granted_at_ms")
            .and_then(Value::as_i64)
            .is_none_or(|granted| {
                granted
                    <= revoke
                        .last_requested_at_ms
                        .max(revoke.event.requested_at_ms)
            }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cingulate_store::GrantRevoke;

    #[test]
    fn a_permission_dated_ahead_is_marked_with_the_time_of_the_request() {
        let pending = PendingRevokes::new(vec![UnconfirmedRevoke {
            event: GrantRevoke {
                revoke_id: "rvk_1".into(),
                module: "aft".into(),
                grant_id: "row".into(),
                granted_at_ms: Some(500),
                requested_at_ms: 500,
                fleet: None,
                check: None,
            },
            last_published_at_ms: None,
            last_requested_at_ms: 100,
        }]);
        let mark = |granted_at_ms| {
            let mut row = json!({"id":"row","granted_at_ms":granted_at_ms});
            pending.mark("aft", &mut row);
            row["revoke_pending"].clone()
        };
        assert_eq!(mark(500), json!({"requested_at_ms":100}));
        assert!(mark(501).is_null(), "given again after the request");
    }
}
