//! Signed containers that come from outside a card.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_grant::{DenyComputers, DenyPayload, DenyRecordFacts, GrantPayload};
use cortexkit_fleet_records::{
    encode_container, Computers, Deny, DenyLift, Grant, Record, Signer, MAX_CONTAINER_BYTES,
};
use serde::Deserialize;
use serde_json::{json, value::RawValue};

use super::{invalid, GrantCardBody, GrantSignature};
use crate::Refusal;

const GRANT_SHAPE: &str = "expected a signed fleet-grant/v1 container with its payload";
const LIFT_SHAPE: &str = "expected a signed fleet-deny-lift/v1 container";
const DENY_SHAPE: &str = "expected a signed fleet-deny/v1 container with its payload";

/// A container as it is sent, before its record is read.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire<'a> {
    #[serde(borrow)]
    record: &'a RawValue,
    signer: Signer,
    signature: String,
    digests: Option<Vec<String>>,
    payload: Option<String>,
}

impl<'a> Wire<'a> {
    fn decode(bytes: &'a [u8], shape: &'static str) -> Result<Self, Refusal> {
        if bytes.len() > MAX_CONTAINER_BYTES {
            return Err(Refusal::invalid(shape));
        }
        serde_json::from_slice(bytes).map_err(|_| Refusal::invalid(shape))
    }

    /// The signature of a person's device. A computer can't allow anything.
    fn device_signature(&self) -> Result<GrantSignature, Refusal> {
        let Signer::Device { fingerprint } = &self.signer else {
            return Err(invalid("signer", "must be a device"));
        };
        GrantSignature::parse_fields(Some(&json!(fingerprint)), Some(&json!(self.signature)))
            .map_err(Refusal::invalid)
    }
}

/// A container whose form was checked as on a card. As there, only the module that
/// enforces the permission verifies the signature.
#[derive(Debug, Clone)]
pub struct SignedGrant {
    pub grant_id: String,
    pub record_digest: String,
    /// Two containers with one id and one payload are the same permission, whoever
    /// signed them and when. The payload names the computers too.
    pub payload_digest: String,
    /// The container, in the form in which Approvals writes one itself.
    pub container: Vec<u8>,
    body: GrantCardBody,
}

impl SignedGrant {
    pub fn decode(bytes: &[u8]) -> Result<Self, Refusal> {
        let mut wire = Wire::decode(bytes, GRANT_SHAPE)?;
        let payload = (wire.payload.take()).ok_or_else(|| Refusal::invalid(GRANT_SHAPE))?;
        let signature = wire.device_signature()?;
        let body = GrantCardBody {
            record_b64url: URL_SAFE_NO_PAD.encode(wire.record.get()),
            payload_b64url: payload,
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

    pub fn record(&self) -> Result<Grant, Refusal> {
        self.body.record("grant")
    }

    pub fn payload(&self) -> Result<GrantPayload, Refusal> {
        self.body.payload()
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

/// A signed record that ends one or more shared denials. Only the modules that
/// enforce them verify the signature.
#[derive(Debug, Clone)]
pub struct SignedLift {
    pub record: DenyLift,
    pub record_digest: String,
    /// The container, in the form in which Approvals writes one itself.
    pub container: Vec<u8>,
}

impl SignedLift {
    pub fn decode(bytes: &[u8]) -> Result<Self, Refusal> {
        let wire = Wire::decode(bytes, LIFT_SHAPE)?;
        let field = "lift.record";
        let record = Record::decode(wire.record.get().as_bytes())
            .map_err(|error| invalid(field, error.code()))?;
        let Record::DenyLift(lift) = &record else {
            return Err(Refusal::invalid(LIFT_SHAPE));
        };
        if wire.payload.is_some() {
            return Err(invalid("lift.payload", "a lift has none"));
        }
        // `cortexkit-fleet-records` reads such a container from 0.2.7 on. Not every module
        // that enforces denials has that version, and an older one would refuse it.
        if wire.digests.is_some() {
            return Err(invalid(
                "lift.digests",
                "one signature can't cover several lifts; sign each lift by itself",
            ));
        }
        let signature = wire.device_signature()?;
        let container = encode_container(&record, &signature.signer, &signature.bytes, None)
            .map_err(|error| invalid("lift container", error.code()))?;
        let record_digest = record
            .canonical_digest()
            .map_err(|error| invalid(field, error.code()))?;
        Ok(Self {
            record: lift.clone(),
            record_digest,
            container,
        })
    }
}

/// A record that a person signed where no card was shown.
#[derive(Debug, Clone)]
pub enum SignedRecord {
    Grant(SignedGrant),
    Lift(SignedLift),
}

impl SignedRecord {
    pub fn decode(bytes: &[u8]) -> Result<Self, Refusal> {
        #[derive(Deserialize)]
        struct Kind {
            record: KindOnly,
        }
        #[derive(Deserialize)]
        struct KindOnly {
            kind: String,
        }
        let lift = bytes.len() <= MAX_CONTAINER_BYTES
            && serde_json::from_slice::<Kind>(bytes)
                .is_ok_and(|container| container.record.kind == "fleet-deny-lift/v1");
        if lift {
            SignedLift::decode(bytes).map(Self::Lift)
        } else {
            SignedGrant::decode(bytes).map(Self::Grant)
        }
    }

    pub fn id(&self) -> &str {
        match self {
            Self::Grant(grant) => &grant.grant_id,
            Self::Lift(lift) => &lift.record.id,
        }
    }

    pub fn record_digest(&self) -> &str {
        match self {
            Self::Grant(grant) => &grant.record_digest,
            Self::Lift(lift) => &lift.record_digest,
        }
    }

    pub fn container(&self) -> &[u8] {
        match self {
            Self::Grant(grant) => &grant.container,
            Self::Lift(lift) => &lift.container,
        }
    }

    /// Refuse a record that would reach nobody. A lift counts whenever it arrives.
    pub fn check_time(&self, now_ms: i64) -> Result<(), Refusal> {
        match self {
            Self::Grant(grant) => grant.check_time(now_ms),
            Self::Lift(_) => Ok(()),
        }
    }

    /// Whether both do the same under the same id. Two permissions may differ in
    /// when they were issued; a lift has no payload, so its record has to be equal.
    pub fn same_effect(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Grant(one), Self::Grant(other)) => one.same_permission(other),
            (Self::Lift(one), Self::Lift(other)) => one.record_digest == other.record_digest,
            _ => false,
        }
    }
}

/// A shared denial as its module holds it. A device or a computer signed it.
#[derive(Debug, Clone)]
pub struct SignedDeny {
    pub record: Deny,
    pub record_digest: String,
    pub record_b64url: String,
    pub payload_b64url: String,
    pub payload: DenyPayload,
}

impl SignedDeny {
    /// Check the form of the container and that the payload belongs to the record.
    pub fn decode(bytes: &[u8]) -> Result<Self, Refusal> {
        let wire = Wire::decode(bytes, DENY_SHAPE)?;
        let field = "deny.record";
        let record = Record::decode(wire.record.get().as_bytes())
            .map_err(|error| invalid(field, error.code()))?;
        let record_digest = record
            .canonical_digest()
            .map_err(|error| invalid(field, error.code()))?;
        let (Record::Deny(record), Some(payload_b64url), None) =
            (record, wire.payload, wire.digests)
        else {
            return Err(Refusal::invalid(DENY_SHAPE));
        };
        let payload = URL_SAFE_NO_PAD
            .decode(&payload_b64url)
            .map_err(|_| invalid("deny.payload", "expected unpadded base64url"))?;
        let payload = DenyPayload::decode(
            &payload,
            DenyRecordFacts {
                id: &record.id,
                issuer: &record.issuer,
                computers: &match &record.computers {
                    Computers::Listed(ids) => DenyComputers::Listed(ids.clone()),
                    Computers::Fleet => DenyComputers::Fleet,
                },
                payload_digest: &record.payload_digest,
            },
        )
        .map_err(|error| invalid("deny.payload", error))?;
        Ok(Self {
            record_b64url: URL_SAFE_NO_PAD.encode(wire.record.get()),
            record,
            record_digest,
            payload_b64url,
            payload,
        })
    }
}
