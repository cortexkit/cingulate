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
    SignedBy,
};
use cingulate_grant::{everyday, render, Names};
use cingulate_store::{option_requires_presence, CardPicksAnswer, ElicitationRecord, State};
use cortexkit_fleet_records::{DeviceKey, KeyBook};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    feature_declared, federated,
    grant_card::{with_subject_names, NameReader},
    invalid, operator, option_group_declared,
    settings::CardCheck,
    text, Handler, Reply, Shown, Stamp,
};

pub(crate) const CAPABILITY: &str = "option-grant/v1";
pub(crate) const FEATURE: &str = "option-grant";
/// Connected Devices sends the keys that sign after a tap only to a module that
/// declares this, because it promises to keep them apart from the keys that ask for
/// the check.
pub(crate) const TAP_KEYS_CAPABILITY: &str = "fleet-guard-tap/v1";
/// Only a reader that declares this gets keys that another computer vouches for.
pub(crate) const OWN_APP_KEYS_CAPABILITY: &str = "own-app-keys/v1";
/// What to do about a signature that was made with a tap where that isn't enough.
pub(crate) const TAP_REFUSED: &str =
    "a tap isn't enough for this answer; sign again with the key that asks for \"Verify it's you\"";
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

/// One permission as an app gets it. `tap` says that neither the person's setting nor
/// the card asks for the check.
fn served(body: &GrantCardBody, names: &Names, tap: bool) -> Result<Value, Refusal> {
    let names = with_subject_names(names, body.subject_names.as_ref());
    let payload = body.payload()?;
    Ok(json!({
        "record_b64url": body.record_b64url,
        "payload_b64url": body.payload_b64url,
        "card": render(&payload, &names),
        // Whether a tap is enough for an answer that signs only this record, or the
        // device has to ask for "Verify it's you" first.
        "signing": if tap && everyday(&payload) { "tap" } else { "check" },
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
            // The answered one already says what was taken.
            if !record.took(option) {
                shown["label"] = json!(option.label);
            }
            shown["grant"] = served(grant, names, record.tap_signs && !option.require_presence)?;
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
    let signature = ["grantSignatures", "grantListSignature"]
        .into_iter()
        .find(|member| params.get(member).is_some());
    if !feature_declared(params, FEATURE) {
        return match signature {
            Some(member) => Err(crate::causes::missing_client_feature(
                "elicitation_invalid_answer",
                format!("{member} requires clientFeatures option-grant"),
            )),
            None => Ok(None),
        };
    }
    // What such an answer takes can't be said. The checks that follow refuse it.
    if answer.check(record, choice).is_err() {
        return Ok(None);
    }
    let taken = record
        .request
        .taken_option_grants(choice, answer.selections)?;
    if taken.is_empty() {
        return match signature {
            Some(member) => Err(Refusal::new(
                "elicitation_invalid_answer",
                format!("{member} requires a choice with a permission to sign"),
            )),
            None => Ok(None),
        };
    }
    CardSignatures::parse(params, &option_signed_things(&taken)).map(Some)
}

/// The device keys that Connected Devices knows, by fingerprint.
pub(crate) struct DeviceKeys {
    /// They ask for "Verify it's you" at every signature.
    first: BTreeMap<String, DeviceKey>,
    /// They sign after a tap.
    second: BTreeMap<String, DeviceKey>,
}

impl KeyBook for DeviceKeys {
    fn device(&self, fingerprint: &str) -> Option<DeviceKey> {
        self.first.get(fingerprint).cloned()
    }

    fn tap_device(&self, fingerprint: &str) -> Option<DeviceKey> {
        self.second.get(fingerprint).cloned()
    }

    fn computer(&self, _: &str) -> Vec<[u8; 32]> {
        Vec::new()
    }
}

impl DeviceKeys {
    /// If one entry can't be read, the whole reply counts as none. Leaving the entry
    /// out would hide that a key stands in both lists, and such a key must not count.
    fn read(reply: Value) -> Option<Self> {
        #[derive(Deserialize)]
        struct Read {
            devices: Vec<Device>,
            /// An older Connected Devices knows no such keys.
            #[serde(default)]
            tap_devices: Vec<Device>,
        }
        #[derive(Deserialize)]
        struct Device {
            fingerprint: String,
            public_key_b64url: String,
            registered_at_ms: u64,
            removed_after: Option<u64>,
            /// The key of the Alfonso on another computer, which that computer vouches
            /// for. It counts for shared permissions. But nobody paired that Alfonso
            /// with this computer, so it can't answer a card here.
            box_id: Option<Value>,
        }
        let keys = |devices: Vec<Device>| {
            devices
                .into_iter()
                .filter(|device| device.box_id.is_none())
                .map(|device| {
                    let key = DeviceKey {
                        public_key: URL_SAFE_NO_PAD.decode(device.public_key_b64url).ok()?,
                        registered_at_ms: device.registered_at_ms,
                        removed_after: device.removed_after,
                    };
                    Some((device.fingerprint, key))
                })
                .collect::<Option<_>>()
        };
        let read: Read = serde_json::from_value(reply).ok()?;
        Some(Self {
            first: keys(read.devices)?,
            second: keys(read.tap_devices)?,
        })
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

    /// Who signed what an answer takes, as far as Connected Devices knows. The key
    /// book is read once for each answer. If it can't be read, an answer that needs
    /// the check (`required`) has to be sent again. For any other answer that is as if
    /// nobody knew the key: the issuer checks the signature again anyway.
    pub(crate) async fn signed_by(
        &self,
        card: &ElicitationRecord,
        choice: &str,
        selections: Option<&Value>,
        signatures: &CardSignatures,
        required: bool,
    ) -> Result<SignedBy, Refusal> {
        let taken = card.request.taken_option_grants(choice, selections)?;
        let keys = match self.device_keys().await {
            Ok(keys) => keys,
            Err(refusal) if required => return Err(refusal),
            Err(_) => return Ok(SignedBy::Unknown),
        };
        let now = self.inner.options.clock.now_ms();
        signatures.signed_by(&option_signed_things(&taken), &keys, now)
    }

    /// Whether this answer may be signed with a tap, by the setting that counts now.
    /// The caller holds the store. The setting changes only under that lock, so it
    /// still counts when the answer is stored.
    pub(crate) fn tap_is_enough(
        &self,
        card: &ElicitationRecord,
        choice: &str,
        selections: Option<&Value>,
    ) -> Result<bool, Refusal> {
        let allowed = self.settings().card_check() == CardCheck::Tap
            && card.request.require_presence != Some(true)
            && !option_requires_presence(&card.request, choice);
        let taken = card.request.taken_option_grants(choice, selections)?;
        let [grant] = taken.as_slice() else {
            return Ok(false);
        };
        Ok(allowed && everyday(&grant.body.payload()?))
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
            return Err(crate::causes::missing_client_feature(
                "elicitation_option_grant_required",
                "consent.picked_grants requires clientFeatures option-grant",
            ));
        }
        let reader = NameReader {
            option_grants: true,
            ..NameReader::default()
        };
        let (names, _) = self
            .grant_card_names(
                PICKED,
                crate::name_deadline(),
                Some(id),
                reader,
                stamp,
                params,
            )
            .await?;
        self.with_visible_card(stamp, params, id, |record| {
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
                let mut value = served(body, &names, record.tap_signs)?;
                value["grant_id"] = json!(grant_id);
                value["section"] = json!(section);
                grants.push(value);
            }
            Ok(json!({"grants": grants, "picksDigest": record.request.picks_digest}))
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The replies as Connected Devices records them, for a reader that declares the
    /// capability for the second keys and for one that doesn't.
    #[test]
    fn the_recorded_key_book_keeps_the_two_kinds_of_keys_apart() {
        let recorded: Value =
            serde_json::from_str(include_str!("../tests/fixtures/tap-key-v1/key-book.json"))
                .unwrap();
        let mut with_second_keys = 0;
        let groups = ["cases", "computers", "fleets"];
        for case in groups.iter().flat_map(|g| recorded[g].as_array().unwrap()) {
            let Some(reply) = case.get("reply") else {
                continue;
            };
            let keys = DeviceKeys::read(reply.clone()).unwrap_or_else(|| panic!("{case}"));
            let listed = |member: &str| reply[member].as_array().cloned().unwrap_or_default();
            assert_eq!(keys.first.len(), listed("devices").len());
            assert_eq!(keys.second.len(), listed("tap_devices").len());
            for device in listed("devices") {
                let fingerprint = device["fingerprint"].as_str().unwrap();
                assert!(keys.device(fingerprint).is_some());
                assert!(keys.tap_device(fingerprint).is_none());
            }
            for device in listed("tap_devices") {
                let fingerprint = device["fingerprint"].as_str().unwrap();
                let key = keys.tap_device(fingerprint).unwrap();
                assert_eq!(json!(key.registered_at_ms), device["registered_at_ms"]);
                assert_eq!(key.removed_after, device["removed_after"].as_u64());
                assert!(keys.device(fingerprint).is_none());
                with_second_keys += 1;
            }
        }
        assert!(with_second_keys > 0);
    }

    #[test]
    fn a_key_that_only_another_computer_vouches_for_answers_no_card() {
        let recorded: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/own-app-key-v1/key-book.json"
        ))
        .unwrap();
        let listed = &recorded["capable_approvals"]["devices"][0];
        assert!(listed["box_id"].is_string());
        let fingerprint = listed["fingerprint"].as_str().unwrap();
        let counts_from = |book: &Value| {
            let keys = DeviceKeys::read(book.clone()).unwrap_or_else(|| panic!("{book}"));
            assert!(keys.tap_device(fingerprint).is_none());
            keys.device(fingerprint).map(|key| key.registered_at_ms)
        };
        assert_eq!(counts_from(&recorded["capable_approvals"]), None);
        assert_eq!(counts_from(&recorded["older_approvals"]), None);

        // The same key can belong to an app that is paired with this computer. Once that
        // app is removed, the other computer still vouches for the key.
        let cases = recorded["same_key_continuity"].as_array().unwrap();
        let read: Vec<_> = cases
            .iter()
            .map(|case| (case["name"].as_str().unwrap(), counts_from(&case["guard"])))
            .collect();
        assert_eq!(
            read,
            [
                ("device_removed_at_150", None),
                ("device_paired_again_at_300", Some(120))
            ]
        );
    }

    #[test]
    fn a_key_book_with_an_unreadable_entry_counts_as_none() {
        let broken = json!([{"fingerprint": "00", "registered_at_ms": 1}]);
        for reply in [
            json!({"devices": broken}),
            json!({"devices": [], "tap_devices": broken}),
            json!({"tap_devices": []}),
        ] {
            assert!(DeviceKeys::read(reply).is_none());
        }
    }
}
