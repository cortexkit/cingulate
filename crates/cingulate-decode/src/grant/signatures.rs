//! The signatures that approve the records of a card with several permissions,
//! or of an automation install.
//!
//! A device signs once for a whole card: one signature over the list of the
//! SHA-256 digests of everything the choice approves (`grantListSignature`).
//! An answer may still hold one signature for each record (`grantSignatures`).
//! A choice that approves only one thing has only that form.

use std::collections::BTreeSet;

use cortexkit_fleet_records::{
    verify, verify_tapped, KeyBook, Record, Refusal as Unverified, Signer,
};
use serde_json::{Map, Value};

use super::{invalid_answer, sha256_hex, GrantCardBody, GrantSignature};
use crate::{flow_secrets::VAULT_ISSUER, Refusal};

const LIST: &str = "grantListSignature";
/// How many digests one signature can cover, as in the signed format.
const LIST_DIGESTS: std::ops::RangeInclusive<usize> = 2..=32;

/// Everything that one choice on a card approves with a device's signature.
#[derive(Default)]
pub struct SignedThings<'a> {
    /// The fleet records by grant id, in card order.
    pub records: Vec<(String, &'a GrantCardBody)>,
    /// Whether the vault also needs its approval envelope signed. All
    /// connections of an automation go into that one envelope.
    pub vault_envelope: bool,
}

impl SignedThings<'_> {
    /// Whether an answer with this choice can hold one signature over a list.
    fn takes_list(&self) -> bool {
        let signed = self.records.len() + usize::from(self.vault_envelope);
        !self.records.is_empty() && LIST_DIGESTS.contains(&signed)
    }

    /// The modules that check the signed list, each for the thing that it
    /// enforces: every record's guard, and the vault for its envelope. `None` if
    /// the choice takes no list.
    pub fn list_guards(&self) -> Result<Option<BTreeSet<String>>, Refusal> {
        if !self.takes_list() {
            return Ok(None);
        }
        let mut guards = self
            .records
            .iter()
            .map(|(_, entry)| entry.record_issuer())
            .collect::<Result<BTreeSet<_>, _>>()?;
        if self.vault_envelope {
            guards.insert(VAULT_ISSUER.into());
        }
        Ok(Some(guards))
    }

    /// Refuse a signed list on a choice that signs nothing or one thing.
    pub fn check_list_member(&self, params: &Value) -> Result<(), Refusal> {
        if params.get(LIST).is_some() && !self.takes_list() {
            return Err(refuse_list(
                " requires a choice that approves permissions and signs 2 to 32 things",
            ));
        }
        Ok(())
    }

    /// The list holds every record of the card. Beyond that it holds only the
    /// envelope's digest, which nobody but the device and the vault can know.
    fn check_covered(&self, digests: &[String]) -> Result<(), Refusal> {
        for (_, entry) in &self.records {
            if !digests.contains(&entry.record_digest()?) {
                return Err(refuse_list(
                    ".digests must hold the digest of every record on this card",
                ));
            }
        }
        match (self.vault_envelope, digests.len() - self.records.len()) {
            (false, 0) | (true, 1) => Ok(()),
            (false, _) => Err(refuse_list(
                ".digests holds a digest that is not of a record on this card",
            )),
            (true, _) => Err(refuse_list(
                ".digests must hold exactly one digest besides the records': the approval envelope for this card's connections",
            )),
        }
    }
}

/// The signatures of an approval, checked against the card they came for.
/// The guard that enforces a permission verifies them. Approvals asks for
/// [`CardSignatures::signed_by`] only on an ordinary card.
pub enum CardSignatures {
    /// One signature for each record, by grant id.
    Each(Vec<(String, GrantSignature)>),
    /// One signature over the digests of everything the choice approves.
    List {
        signature: GrantSignature,
        digests: Vec<String>,
    },
}

/// What the known device keys say about the signatures of one answer. A device can
/// have two keys: the first asks for "Verify it's you" at every signature, the
/// second signs after a tap.
///
/// The order of the variants matters: if the records of one answer differ, the
/// answer gets the variant that is listed last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SignedBy {
    /// Everything was signed with first keys.
    Check,
    /// The answer signs one record, with a second key. Whether a tap is enough for
    /// that record isn't said.
    Tap,
    /// No known key made the signature, or the record fails another check. The key
    /// may still arrive.
    Unknown,
    /// A second key signed what a tap is never enough for: more than one record. Or
    /// the key has been removed.
    TapRefused,
    /// A device signed something else than what the answer takes.
    SomethingElse { tap: bool },
}

impl CardSignatures {
    /// Read the signatures of an approval. This is the only place that says
    /// which of the two forms an answer may have.
    pub fn parse(params: &Value, things: &SignedThings<'_>) -> Result<Self, Refusal> {
        things.check_list_member(params)?;
        match (params.get(LIST), params.get("grantSignatures")) {
            (Some(_), Some(_)) => Err(refuse_list(" and grantSignatures exclude each other")),
            (Some(list), None) => parse_list(list, things),
            // Apps from before the list send this for several records, too.
            (None, each) => parse_each(each, things).map(Self::Each),
        }
    }

    /// One container for each record, in card order. The card is read again
    /// from the store before an answer commits, so its records are compared
    /// with the signatures once more and no partial set can be stored.
    pub fn containers(&self, things: &SignedThings<'_>) -> Result<Vec<(String, Vec<u8>)>, Refusal> {
        match self {
            Self::Each(signatures) => {
                if things.records.is_empty() || signatures.len() != things.records.len() {
                    return Err(invalid_answer(
                        "grantSignatures must hold exactly one signature for every record the choice approves",
                    ));
                }
                things
                    .records
                    .iter()
                    .map(|(id, entry)| {
                        let (_, signature) = signatures
                            .iter()
                            .find(|(signed, _)| signed == id)
                            .ok_or_else(|| {
                                invalid_answer(
                                    "grantSignatures must name the grant_id of every record the choice approves",
                                )
                            })?;
                        entry.signed_container(signature, None)
                    })
                    .collect()
            }
            Self::List { signature, digests } => {
                things.check_covered(digests)?;
                things
                    .records
                    .iter()
                    .map(|(_, entry)| entry.signed_container(signature, Some(digests)))
                    .collect()
            }
        }
    }
}

impl CardSignatures {
    /// Who signed what the answer takes, according to `keys`.
    pub fn signed_by(
        &self,
        things: &SignedThings<'_>,
        keys: &dyn KeyBook,
        now_ms: i64,
    ) -> Result<SignedBy, Refusal> {
        let mut answer = SignedBy::Check;
        for ((id, entry), (_, container)) in things.records.iter().zip(self.containers(things)?) {
            let signed = match entry.verified(verify, &container, keys, now_ms)? {
                Ok(()) => SignedBy::Check,
                Err(Unverified::SignatureInvalid) => SignedBy::SomethingElse { tap: false },
                Err(Unverified::SignerUnknown) => {
                    match entry.verified(verify_tapped, &container, keys, now_ms)? {
                        Ok(()) if things.records.len() == 1 => SignedBy::Tap,
                        Ok(()) => SignedBy::TapRefused,
                        Err(Unverified::SignatureInvalid) => SignedBy::SomethingElse { tap: true },
                        // The refusal is the same for a key that nobody knows.
                        Err(_) if self.has_second_key(id, keys) => SignedBy::TapRefused,
                        Err(_) => SignedBy::Unknown,
                    }
                }
                Err(_) => SignedBy::Unknown,
            };
            answer = answer.max(signed);
        }
        Ok(answer)
    }

    /// Whether the signature over this record names a second key. A key in both
    /// lists of the key book counts as unknown.
    fn has_second_key(&self, grant_id: &str, keys: &dyn KeyBook) -> bool {
        let signature = match self {
            Self::List { signature, .. } => Some(signature),
            Self::Each(signatures) => signatures
                .iter()
                .find(|(signed, _)| signed == grant_id)
                .map(|(_, signature)| signature),
        };
        signature.is_some_and(|signature| match &signature.signer {
            Signer::Device { fingerprint } => {
                keys.tap_device(fingerprint).is_some() && keys.device(fingerprint).is_none()
            }
            _ => false,
        })
    }
}

fn parse_list(list: &Value, things: &SignedThings<'_>) -> Result<CardSignatures, Refusal> {
    let fields = list
        .as_object()
        .ok_or_else(|| refuse_list(" must be an object: {signer, digests, signature_b64url}"))?;
    if has_unknown_member(fields, &["signer", "digests", "signature_b64url"]) {
        return Err(refuse_list(" contains an unknown member"));
    }
    let signature =
        GrantSignature::parse_fields(fields.get("signer"), fields.get("signature_b64url"))
            .map_err(|detail| refuse_list(&format!(".{detail}")))?;
    let digests = fields
        .get("digests")
        .and_then(Value::as_array)
        .filter(|digests| LIST_DIGESTS.contains(&digests.len()))
        .ok_or_else(|| refuse_list(".digests must be an array of 2 to 32 digests"))?
        .iter()
        .map(|digest| {
            digest
                .as_str()
                .filter(|digest| sha256_hex(digest))
                .map(str::to_owned)
                .ok_or_else(|| refuse_list(".digests must hold lowercase SHA-256 hex"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if !digests.windows(2).all(|pair| pair[0] < pair[1]) {
        return Err(refuse_list(".digests must be strictly ascending"));
    }
    things.check_covered(&digests)?;
    Ok(CardSignatures::List { signature, digests })
}

fn parse_each(
    supplied: Option<&Value>,
    things: &SignedThings<'_>,
) -> Result<Vec<(String, GrantSignature)>, Refusal> {
    let supplied = supplied.and_then(Value::as_array).ok_or_else(|| {
        invalid_answer(
            "approve requires grantSignatures: [{grant_id, signer, signature_b64url}], one for every grant entry",
        )
    })?;
    let mut signatures: Vec<(String, GrantSignature)> = Vec::new();
    for (index, item) in supplied.iter().enumerate() {
        let refuse = |detail: &str| invalid_answer(&format!("grantSignatures[{index}]{detail}"));
        let fields = item
            .as_object()
            .ok_or_else(|| refuse(" must be an object"))?;
        if has_unknown_member(fields, &["grant_id", "signer", "signature_b64url"]) {
            return Err(refuse(" contains an unknown member"));
        }
        let grant_id = fields
            .get("grant_id")
            .and_then(Value::as_str)
            .ok_or_else(|| refuse(".grant_id must be a string"))?;
        if !things.records.iter().any(|(id, _)| id == grant_id) {
            return Err(refuse(".grant_id names no grant entry on this card"));
        }
        if signatures.iter().any(|(id, _)| id == grant_id) {
            return Err(refuse(".grant_id repeats an earlier signature"));
        }
        let signature =
            GrantSignature::parse_fields(fields.get("signer"), fields.get("signature_b64url"))
                .map_err(|detail| refuse(&format!(".{detail}")))?;
        signatures.push((grant_id.to_owned(), signature));
    }
    if signatures.len() != things.records.len() {
        return Err(invalid_answer(
            "grantSignatures must hold exactly one signature for every grant entry",
        ));
    }
    Ok(signatures)
}

fn has_unknown_member(fields: &Map<String, Value>, known: &[&str]) -> bool {
    fields.keys().any(|key| !known.contains(&key.as_str()))
}

fn refuse_list(detail: &str) -> Refusal {
    invalid_answer(&format!("{LIST}{detail}"))
}

impl GrantCardBody {
    /// The digest that a signed list holds for this record. A record is only
    /// accepted in its canonical form, so this is the digest of the exact bytes
    /// in `record_b64url`.
    fn record_digest(&self) -> Result<String, Refusal> {
        Record::Grant(self.record("grant")?)
            .canonical_digest()
            .map_err(|error| super::invalid("grant.record_b64url", error.code()))
    }
}
