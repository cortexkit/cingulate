use std::collections::BTreeSet;

use cingulate_decode::Refusal;
use cingulate_grant::{render_computers, Names};
use cingulate_store::ElicitationRecord;
use serde_json::{json, Value};

use crate::{feature_declared, Handler, Stamp};

pub const FEATURE: &str = "secret-use-envelope";

impl Handler {
    /// Resolve fleet issuing-vault names with the same Connected Devices lookup
    /// used by grant cards, outside the store lock.
    pub(super) async fn secret_use_names(
        &self,
        stamp: &Stamp,
        method: &str,
        operator_surface: bool,
        id: Option<&str>,
        params: &Value,
    ) -> Result<Names, Refusal> {
        if !stamp.is_vault_statement_approver() || !feature_declared(params, FEATURE) {
            return Ok(Names::default());
        }
        let now = self.inner.options.clock.now_ms();
        let records = match method {
            "consent.list_pending" => {
                self.with_store(|store| store.pending_secret_use_envelope(now))
                    .await?
            }
            "consent.answer" | "consent.get" if operator_surface => self
                .with_store(|store| store.get_phone(id.expect("operator card id"), now))
                .await?
                .into_iter()
                .collect(),
            _ => return Ok(Names::default()),
        };
        let mut machine_ids = BTreeSet::new();
        for record in records {
            if let Some(body) = &record.request.secret_use {
                machine_ids.extend(body.fleet_machine_id()?);
            }
        }
        Ok(self.lookup_grant_computers(machine_ids).await.0)
    }
}

/// Add the issuing computer only to fleet statements. Older statement versions
/// keep their existing served shape byte for byte.
pub(super) fn project(mut value: Value, record: &ElicitationRecord, names: &Names) -> Value {
    let Some(machine_id) = record
        .request
        .secret_use
        .as_ref()
        .and_then(|body| body.fleet_machine_id().ok().flatten())
    else {
        return value;
    };
    if let Some(computer) = render_computers(&[machine_id], names).pop() {
        value["secretUse"]["computer"] = json!(computer);
    }
    value
}
