//! A signed `fleet-grant/v1` container that comes from outside a card.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_records::{Record, Signer, MAX_CONTAINER_BYTES};
use serde::Deserialize;
use serde_json::{json, value::RawValue};

use super::{invalid, GrantCardBody, GrantSignature};
use crate::Refusal;

/// A container whose form was checked as on a card. As there, only the module that
/// enforces the permission verifies the signature.
#[derive(Debug, Clone)]
pub struct SignedGrant {
    pub grant_id: String,
    pub record_digest: String,
    /// Two containers with one id and one payload are the same permission, whoever
    /// signed them and when.
    pub payload_digest: String,
    /// The container, in the form in which Approvals writes one itself.
    pub container: Vec<u8>,
    body: GrantCardBody,
}

impl SignedGrant {
    pub fn decode(bytes: &[u8]) -> Result<Self, Refusal> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire<'a> {
            #[serde(borrow)]
            record: &'a RawValue,
            signer: Signer,
            signature: String,
            digests: Option<Vec<String>>,
            payload: String,
        }
        let shape = "expected a signed fleet-grant/v1 container with its payload";
        if bytes.len() > MAX_CONTAINER_BYTES {
            return Err(Refusal::invalid(shape));
        }
        let wire: Wire = serde_json::from_slice(bytes).map_err(|_| Refusal::invalid(shape))?;
        let Signer::Device { fingerprint } = &wire.signer else {
            return Err(invalid("signer", "must be a device"));
        };
        let signature =
            GrantSignature::parse_fields(Some(&json!(fingerprint)), Some(&json!(wire.signature)))
                .map_err(Refusal::invalid)?;
        let body = GrantCardBody {
            record_b64url: URL_SAFE_NO_PAD.encode(wire.record.get()),
            payload_b64url: wire.payload,
            subject_names: None,
        };
        let payload = body.payload()?;
        let record = body.record("grant")?;
        if record.issuer != payload.issuer() {
            return Err(invalid(
                "grant.payload_b64url.issuer",
                "must equal the record's issuer",
            ));
        }
        let payload_digest = record.payload_digest.clone();
        let record_digest = Record::Grant(record)
            .canonical_digest()
            .map_err(|error| invalid("grant.record_b64url", error.code()))?;
        let (grant_id, container) = body.signed_container(&signature, wire.digests.as_deref())?;
        Ok(Self {
            grant_id,
            record_digest,
            payload_digest,
            container,
            body,
        })
    }

    /// Refuse a permission that ended or that can't be delivered any more.
    pub fn check_time(&self, now_ms: i64) -> Result<(), Refusal> {
        self.body.deadline(now_ms, None)?;
        if self.body.ended(now_ms)? {
            return Err(invalid("grant.payload_b64url.expires_at_ms", "has passed"));
        }
        Ok(())
    }

    /// Whether both allow the same under the same id.
    pub fn same_permission(&self, other: &Self) -> bool {
        self.grant_id == other.grant_id && self.payload_digest == other.payload_digest
    }
}
