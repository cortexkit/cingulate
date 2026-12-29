//! Admission and app replies for a card that gives a recovery key to another computer.
use cingulate_store::{
    AnswerOutcome, ConsentStore, ElicitationRecord, RecoveryTransferRoute, TransferChoice,
};
use serde_json::{json, Value};

use crate::{checked_feature_declared, own_cards, store_error, Handler, Reply, Stamp, VAULT};

pub(super) const KIND: &str = "vault_recovery_transfer";
pub(super) const FEATURE: &str = "vault-recovery-transfer";
pub(super) const CAPABILITY: &str = "vault-recovery-transfer/v1";

pub(super) fn filer(stamp: &Stamp) -> bool {
    stamp.label() == VAULT && own_cards::on_own_route(stamp) && !stamp.harness.starts_with("fed-")
}

impl Stamp {
    pub(super) fn transfer_route(&self, params: &Value) -> Option<RecoveryTransferRoute> {
        if !self.operator_surface
            || !checked_feature_declared(params, FEATURE).unwrap_or_default()
            || !checked_feature_declared(params, "served-time").unwrap_or_default()
        {
            return None;
        }
        if self.is_alfonso_desktop() {
            Some(RecoveryTransferRoute::LocalDesktop)
        } else if self.production_peer_build {
            Some(RecoveryTransferRoute::Phone {
                device: self.paired_phone_device()?.to_owned(),
            })
        } else {
            None
        }
    }

    pub(super) fn transfer_visible(&self, record: &ElicitationRecord, params: &Value) -> bool {
        record
            .request
            .vault_recovery_transfer
            .as_ref()
            .is_some_and(|transfer| {
                self.transfer_route(params)
                    .is_some_and(|route| route.named_by(transfer))
            })
    }
}

fn choice(params: &Value) -> Option<TransferChoice<'_>> {
    let fields = params.as_object()?;
    let common = |key| matches!(key, "elicitationId" | "choiceId" | "clientFeatures");
    match fields.get("choiceId")?.as_str()? {
        "decline" if fields.keys().all(|key| common(key.as_str())) => Some(TransferChoice::Decline),
        "allow"
            if fields.keys().all(|key| {
                common(key.as_str())
                    || matches!(key.as_str(), "envelope_b64url" | "signature_b64url")
            }) =>
        {
            Some(TransferChoice::Allow {
                envelope: fields.get("envelope_b64url")?.as_str()?,
                signature: fields.get("signature_b64url")?.as_str()?,
            })
        }
        _ => None,
    }
}

impl Handler {
    pub(super) async fn try_answer_transfer(
        &self,
        stamp: &Stamp,
        id: &str,
        params: &Value,
    ) -> Result<Option<Value>, cingulate_decode::Refusal> {
        let Some(route) = stamp.transfer_route(params) else {
            return Ok(None);
        };
        let mutation = self
            .with_store(|store| {
                let now = self.inner.options.clock.now_ms();
                let named = store.get_phone(id, now)?.is_some_and(|record| {
                    record
                        .request
                        .vault_recovery_transfer
                        .as_ref()
                        .is_some_and(|transfer| route.named_by(transfer))
                });
                named
                    .then(|| store.answer_recovery_transfer(id, route, choice(params), now))
                    .transpose()
            })
            .await?;
        match mutation {
            Some(mutation) => self.transfer_answer_reply(mutation).await.map(Some),
            None => Ok(None),
        }
    }

    async fn transfer_answer_reply(
        &self,
        mutation: cingulate_store::Mutation<AnswerOutcome>,
    ) -> Reply {
        self.settlements(&mutation.settlements).await;
        Ok(match mutation.value {
            AnswerOutcome::Answered(record) => {
                json!({"ok":true,"alreadyAnswered":false,"elicitation":self.project(&record, true)})
            }
            AnswerOutcome::AlreadyAnswered(record) => {
                json!({"ok":true,"alreadyAnswered":true,"elicitation":self.project(&record, true)})
            }
            AnswerOutcome::Conflict(record) => {
                json!({"ok":false,"code":"conflict","elicitation":self.project(&record, true)})
            }
            _ => json!({"ok":false,"code":"not_found"}),
        })
    }

    pub(super) async fn transfer_watch_visible(
        &self,
        stamp: &Stamp,
        params: &Value,
        id: &str,
    ) -> Result<bool, cingulate_decode::Refusal> {
        let Some(route) = stamp.transfer_route(params) else {
            return Ok(false);
        };
        self.with_store(|store| {
            let record = store.get_phone(id, self.inner.options.clock.now_ms())?;
            Ok(record
                .and_then(|record| record.request.vault_recovery_transfer)
                .is_some_and(|transfer| route.named_by(&transfer)))
        })
        .await
    }
}

/// Treat a hidden answer exactly as a missing card. The ordinary answer path
/// still checks the same malformed fields before reporting an unknown id.
pub(super) fn answer_record(
    store: &ConsentStore,
    id: &str,
    now: i64,
    stamp: &Stamp,
    params: &Value,
) -> Result<Option<ElicitationRecord>, cingulate_decode::Refusal> {
    Ok(store
        .get_phone(id, now)
        .map_err(store_error)?
        .filter(|record| {
            record.request.vault_recovery_transfer.is_none()
                || stamp.transfer_visible(record, params)
        }))
}
