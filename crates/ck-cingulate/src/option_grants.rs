//! Signed permissions on an ordinary card, behind an option and behind the ticks
//! of a section: who may file them, what an app gets and what an answer signs.
//!
//! An app that doesn't declare the feature gets the card as if it had none, and
//! its answer is the choice for this computer.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_decode::{
    option_signed_things, CardSignatures, ConsentRequest, GrantCardBody, OptionGrant, Refusal,
};
use cingulate_grant::{render, Names};
use cingulate_store::{CardPicksAnswer, ElicitationRecord, State};
use cortexkit_fleet_records::{DeviceKey, KeyBook};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    feature_declared, federated,
    grant_card::{with_subject_names, NameReader},
    invalid, operator, option_group_declared, store_error, text, Handler, Reply, Shown, Stamp,
};

pub(crate) const CAPABILITY: &str = "option-grant/v1";
pub(crate) const FEATURE: &str = "option-grant";
/// The query that says what the ticked options would sign.
pub(crate) const PICKED: &str = "consent.picked_grants";
/// Agents and Projects asks who may use a service of another module, which then
/// issues the permission.
const ASKS_FOR_OTHERS: &str = "reserved:entorhinal";
/// How long an answer waits for the device keys. The person sees no result until
/// then.
const KEY_BOOK_TIMEOUT: Duration = Duration::from_secs(2);

/// Check who issues a filing's permissions. As on a permission card, a computer
/// can't file them for another one.
pub(crate) fn check_filing(stamp: &Stamp, request: &ConsentRequest) -> Result<(), Refusal> {
    if !request.has_option_grants() {
        return Ok(());
    }
    if federated::facts(stamp)?.is_some() {
        return Err(Refusal::new(
            "elicitation_invalid_request",
            "grant: a paired computer can't file permissions to sign",
        ));
    }
    let filer = stamp.label().strip_prefix("reserved:");
    for grant in request.option_grants()? {
        let provider = grant
            .provider_module
            .as_deref()
            .filter(|_| stamp.label() == ASKS_FOR_OTHERS);
        grant.check_issuer(|issuer| filer == Some(issuer) || provider == Some(issuer))?;
    }
    Ok(())
}

/// One permission as an app gets it.
fn served(body: &GrantCardBody, names: &Names) -> Result<Value, Refusal> {
    let names = with_subject_names(names, body.subject_names.as_ref());
    Ok(json!({
        "record_b64url": body.record_b64url,
        "payload_b64url": body.payload_b64url,
        "card": render(&body.payload()?, &names),
        // The device signs after "Verify it's you".
        "signing": "check",
    }))
}

/// Add to an operator's card what only an app with the feature gets.
pub(crate) fn project(
    value: &mut Value,
    record: &ElicitationRecord,
    names: &Names,
) -> Result<(), Refusal> {
    for option in &record.request.options {
        let Some(grant) = &option.grant else {
            continue;
        };
        let shown = value["options"]
            .as_array_mut()
            .and_then(|options| options.iter_mut().find(|shown| shown["id"] == option.id));
        if let Some(shown) = shown {
            shown["label"] = json!(option.label);
            shown["grant"] = served(grant, names)?;
        }
    }
    let sections = record
        .request
        .card_picks
        .iter()
        .flat_map(|picks| picks["sections"].as_array().into_iter().flatten());
    for (index, section) in sections.enumerate() {
        if section.get("grant").is_some() {
            value["cardPicks"]["sections"][index]["signsGrants"] = json!(true);
        }
    }
    Ok(())
}

/// The modules that check a signed list on this card, or `None` if no answer to it
/// can sign two permissions.
pub(crate) fn list_guards(request: &ConsentRequest) -> Option<BTreeSet<String>> {
    if request.most_signed_option_grants() < 2 {
        return None;
    }
    let mut grants = request.option_grants().ok()?;
    // An answer takes one option, and the filer issues the permissions of all.
    let mut options = 0;
    grants.retain(|grant| {
        options += usize::from(grant.section.is_none());
        grant.section.is_some() || options == 1
    });
    option_signed_things(&grants).list_guards().ok()?
}

/// The signatures of an answer. `None` is the choice for this computer, or an
/// answer that takes nothing with a permission.
pub(crate) fn check_answer(
    record: &ElicitationRecord,
    choice: &str,
    params: &Value,
    answer: &CardPicksAnswer<'_>,
) -> Result<Option<CardSignatures>, Refusal> {
    let unsigned = |reason: &str| match ["grantSignatures", "grantListSignature"]
        .into_iter()
        .find(|member| params.get(member).is_some())
    {
        Some(member) => Err(Refusal::new(
            "elicitation_invalid_answer",
            format!("{member} {reason}"),
        )),
        None => Ok(None),
    };
    if !feature_declared(params, FEATURE) {
        return unsigned("requires clientFeatures option-grant");
    }
    // What such an answer takes can't be said. The checks that follow refuse it.
    if answer.check(record, choice).is_err() {
        return Ok(None);
    }
    let taken = record
        .request
        .taken_option_grants(choice, answer.selections)?;
    if taken.is_empty() {
        return unsigned("requires a choice with a permission to sign");
    }
    CardSignatures::parse(params, &option_signed_things(&taken)).map(Some)
}

/// What Connected Devices knows about the devices that sign after "Verify it's
/// you".
pub(crate) struct DeviceKeys(BTreeMap<String, DeviceKey>);

impl KeyBook for DeviceKeys {
    fn device(&self, fingerprint: &str) -> Option<DeviceKey> {
        self.0.get(fingerprint).cloned()
    }

    fn computer(&self, _: &str) -> Vec<[u8; 32]> {
        Vec::new()
    }
}

impl DeviceKeys {
    /// Only `devices` counts. Keys that sign without the check stand elsewhere in
    /// the reply and are no proof that somebody was verified.
    fn read(reply: Value) -> Option<Self> {
        #[derive(Deserialize)]
        struct Read {
            devices: Vec<Device>,
        }
        #[derive(Deserialize)]
        struct Device {
            fingerprint: String,
            public_key_b64url: String,
            registered_at_ms: u64,
            removed_after: Option<u64>,
        }
        let read: Read = serde_json::from_value(reply).ok()?;
        read.devices
            .into_iter()
            .map(|device| {
                let key = DeviceKey {
                    public_key: URL_SAFE_NO_PAD.decode(device.public_key_b64url).ok()?,
                    registered_at_ms: device.registered_at_ms,
                    removed_after: device.removed_after,
                };
                Some((device.fingerprint, key))
            })
            .collect::<Option<_>>()
            .map(Self)
    }
}

impl Handler {
    async fn device_keys(&self) -> Result<DeviceKeys, Refusal> {
        let runtime = self.permissions_runtime();
        let reply = tokio::time::timeout(
            KEY_BOOK_TIMEOUT,
            runtime.call("callosum", "callosum.fleet_keybook_read", json!({})),
        )
        .await;
        reply
            .ok()
            .and_then(Result::ok)
            .and_then(DeviceKeys::read)
            .ok_or_else(|| {
                Refusal::new(
                    "consent_unavailable",
                    "Connected Devices can't confirm the signature now; send the same answer again",
                )
            })
    }

    /// Whether the signatures of an answer were made by a device that Connected
    /// Devices knows, for everything that the answer takes. Such a device only
    /// signs after "Verify it's you", so nobody has to be asked again.
    pub(crate) async fn signature_verifies(
        &self,
        card: &ElicitationRecord,
        choice: &str,
        selections: Option<&Value>,
        signatures: &CardSignatures,
    ) -> Result<bool, Refusal> {
        let taken = card.request.taken_option_grants(choice, selections)?;
        let containers = signatures.containers(&option_signed_things(&taken))?;
        let keys = self.device_keys().await?;
        let now = self.inner.options.clock.now_ms();
        for (grant, (_, container)) in taken.iter().zip(&containers) {
            if !grant.body.signature_verifies(container, &keys, now)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether an answer carries a signature over something that it doesn't take,
    /// such as the record from before a tick changed. The issuer would refuse it
    /// later, when nobody looks any more. Without a word from Connected Devices
    /// nothing is known, and then that is what happens.
    pub(crate) async fn signature_is_wrong(
        &self,
        card: &ElicitationRecord,
        choice: &str,
        selections: Option<&Value>,
        signatures: &CardSignatures,
    ) -> Result<bool, Refusal> {
        let taken = card.request.taken_option_grants(choice, selections)?;
        let containers = signatures.containers(&option_signed_things(&taken))?;
        let Ok(keys) = self.device_keys().await else {
            return Ok(false);
        };
        let now = self.inner.options.clock.now_ms();
        for (grant, (_, container)) in taken.iter().zip(&containers) {
            if grant.body.signature_is_wrong(container, &keys, now)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// `consent.picked_grants`: what an approving answer with these ticks signs
    /// for the sections of a card. It stores nothing.
    pub(crate) async fn picked_grants(&self, stamp: &Stamp, params: &Value) -> Reply {
        operator(stamp)?;
        let closed = params.as_object().is_some_and(|fields| {
            fields.keys().all(|key| {
                matches!(
                    key.as_str(),
                    "elicitationId" | "picksDigest" | "selections" | "clientFeatures"
                )
            })
        });
        if !closed {
            return Err(invalid(
                "consent.picked_grants takes only elicitationId, picksDigest, selections and clientFeatures",
            ));
        }
        let shown = Shown::new(stamp, params, option_group_declared(params)?);
        let id = text(params, "elicitationId")?;
        if !shown.option_grants {
            return Err(Refusal::new(
                "elicitation_option_grant_required",
                "consent.picked_grants requires clientFeatures option-grant",
            ));
        }
        let reader = NameReader {
            option_grants: true,
            ..NameReader::default()
        };
        let (names, _) = self
            .grant_card_names(PICKED, true, Some(id), reader, stamp, params)
            .await?;
        let now = self.inner.options.clock.now_ms();
        let guard = self.inner.store.lock().await;
        let store = guard
            .as_ref()
            .ok_or_else(|| Refusal::new("consent_unavailable", "consent store is not open"))?;
        let events = match store.sweep(now) {
            Ok(events) => events,
            Err(error) => {
                self.note_writes(store);
                return Err(store_error(error));
            }
        };
        self.previews().forget_settled(&events);
        let result = (|| {
            let record = store
                .get_phone(id, now)
                .map_err(store_error)?
                .filter(|record| stamp.card_visible(record, params))
                .ok_or_else(|| Refusal::new("elicitation_not_found", "elicitation not found"))?;
            if record.state != State::Pending {
                return Err(Refusal::new(
                    "elicitation_not_pending",
                    "the card is no longer pending, so there is nothing to sign",
                ));
            }
            let answer = CardPicksAnswer {
                selections: params.get("selections"),
                digest: params.get("picksDigest"),
                ..CardPicksAnswer::default()
            };
            if let Err(refusal) = answer.check_picks(&record.request) {
                return self.card_answer_refused(
                    &record,
                    refusal,
                    &names,
                    &Default::default(),
                    shown,
                );
            }
            let mut grants = Vec::new();
            for grant in record.request.picked_option_grants(answer.selections)? {
                let OptionGrant {
                    grant_id,
                    section,
                    body,
                    ..
                } = &grant;
                let mut value = served(body, &names)?;
                value["grant_id"] = json!(grant_id);
                value["section"] = json!(section);
                grants.push(value);
            }
            Ok(json!({"grants": grants, "picksDigest": record.request.picks_digest}))
        })();
        self.note_writes(store);
        drop(guard);
        self.settlements(&events).await;
        result
    }
}
