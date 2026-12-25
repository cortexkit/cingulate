//! One device signature over everything a card asks for, with real test keys,
//! and the check of the containers that Approvals builds from it.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ck_cingulate::{PermissionsCatalog, Stamp};
use cortexkit_fleet_records::{
    fingerprint, list_signing_input, verify, verify_list, Context, DeviceKey, KeyBook, Kind,
    Record, Refusal, Signer,
};
use p256::ecdsa::{Signature, SigningKey};
use rsa::{
    pkcs8::EncodePublicKey,
    signature::{SignatureEncoding, Signer as _},
    BigUint, RsaPrivateKey, RsaPublicKey,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::support::Fixture;

pub fn decode(text: &Value) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(text.as_str().unwrap()).unwrap()
}

pub fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The digest that a signed list holds for one signed thing: over the bytes the
/// card carries, not over a document built again from them.
pub fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// The digest of a card entry's record.
pub fn record_digest(entry: &Value) -> String {
    digest(&decode(&entry["record_b64url"]))
}

/// Public test data: the primes of the one RSA test key.
const RSA_PRIMES: [&str; 2] = [
    "\
     fa4135a317a2cd5dd6a33ec81ab34302400a8b0f8974febb39cf75109ab6a92c\
     1686a15619b636696ad4ec6863997e62528bbb3577b92f1c71ae25227e194b9c\
     09361529a676fe341c0b10fb8c87807e062635bae42454062b51559b477aac98\
     b285ae6133b4979e55f308feac9023695925965e95c71d0aa35978d41c700cc7\
     ",
    "\
     fec463dce6a013df49e30f377f86d3391dfbdd5e81c273117586c76868e69540\
     effa4088b95f5e1e9fee6110539c66d9d98c53d765f5308be5679cdf7e9e64a9\
     6f724dab33efbf398702f0ed5a0b6115817ca7de761ecbdc6c1fe449ed45ba9e\
     fd08ff626a87c797b281a4205c2b98b02343710872a1e73d722234de86590339\
     ",
];

pub enum Key {
    P256(SigningKey),
    Rsa(Box<rsa::pkcs1v15::SigningKey<Sha256>>, Vec<u8>),
}

/// The test key of a device that approves cards.
pub struct Device {
    key: Key,
    pub fingerprint: String,
}

impl Device {
    pub fn p256(scalar: u8) -> Self {
        Self::new(Key::P256(SigningKey::from_slice(&[scalar; 32]).unwrap()))
    }

    /// The invented key that `RsaPrivateKey::new` makes with 2048 bits from a
    /// `ChaCha20Rng` with the seed `[42; 32]`. Its two primes stand here because
    /// finding them takes seconds in every test program. The recorded signatures
    /// fail if another key stands here.
    pub fn rsa() -> Self {
        let prime = |hex: &str| BigUint::parse_bytes(hex.as_bytes(), 16).unwrap();
        let private = RsaPrivateKey::from_p_q(
            prime(RSA_PRIMES[0]),
            prime(RSA_PRIMES[1]),
            BigUint::from(65_537_u32),
        )
        .unwrap();
        let public = RsaPublicKey::from(&private).to_public_key_der().unwrap();
        Self::new(Key::Rsa(
            Box::new(rsa::pkcs1v15::SigningKey::new(private)),
            public.as_bytes().to_vec(),
        ))
    }

    fn new(key: Key) -> Self {
        let mut device = Self {
            key,
            fingerprint: String::new(),
        };
        device.fingerprint = fingerprint(&device.public_key());
        device
    }

    pub fn public_key(&self) -> Vec<u8> {
        match &self.key {
            Key::P256(key) => key
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .into(),
            Key::Rsa(_, public) => public.clone(),
        }
    }

    pub fn signer(&self) -> Signer {
        Signer::Device {
            fingerprint: self.fingerprint.clone(),
        }
    }

    pub fn sign(&self, text: &[u8]) -> Vec<u8> {
        match &self.key {
            Key::P256(key) => {
                let signature: Signature = key.sign(text);
                let signature = signature.normalize_s().unwrap_or(signature);
                signature.to_der().as_bytes().to_vec()
            }
            Key::Rsa(key, _) => key.sign(text).to_vec(),
        }
    }

    /// `grantListSignature` over these digests, in any order.
    pub fn sign_list(&self, digests: &[String]) -> Value {
        let text = list_signing_input(digests, &self.signer()).unwrap();
        let mut sorted = digests.to_vec();
        sorted.sort();
        json!({
            "signer": self.fingerprint,
            "digests": sorted,
            "signature_b64url": encode(&self.sign(&text)),
        })
    }

    /// What this device signs for a card: `things` are the names of the signed
    /// things with their digests.
    pub fn signing_input(&self, things: &[(String, String)]) -> Value {
        let digests: Vec<_> = things.iter().map(|(_, digest)| digest.clone()).collect();
        let list = self.sign_list(&digests);
        let named: Vec<_> = list["digests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|digest| {
                let (of, _) = things.iter().find(|(_, d)| digest == d).unwrap();
                json!({"digest":digest,"of":of})
            })
            .collect();
        let (algorithm, form) = match &self.key {
            Key::P256(_) => ("p256", "uncompressed SEC1 point"),
            Key::Rsa(..) => ("rsa-2048", "SubjectPublicKeyInfo DER"),
        };
        json!({
            "digests": named,
            "text_b64url": encode(&list_signing_input(&digests, &self.signer()).unwrap()),
            "algorithm": algorithm,
            "public_key_b64url": encode(&self.public_key()),
            "public_key_form": form,
            "signature_b64url": list["signature_b64url"],
        })
    }
}

impl KeyBook for Device {
    fn device(&self, fingerprint: &str) -> Option<DeviceKey> {
        (fingerprint == self.fingerprint).then(|| DeviceKey {
            public_key: self.public_key(),
            registered_at_ms: 0,
            removed_after: None,
        })
    }

    fn computer(&self, _: &str) -> Vec<[u8; 32]> {
        vec![]
    }
}

/// Verify a container as the guard that enforces the permission does, and show
/// that the check looks at the list: with any one digest changed it fails.
pub fn verify_container(container: &Value, entry: &Value, list: &Value, device: &Device) {
    let bytes = decode(container);
    let record = Record::decode(&decode(&entry["record_b64url"])).unwrap();
    let Record::Grant(grant) = &record else {
        panic!("a card holds only grants")
    };
    let check = |bytes: &[u8]| {
        let cortexkit_fleet_records::Computers::Listed(computers) = &grant.computers else {
            panic!("a card's record lists its computers")
        };
        verify(
            bytes,
            &Context {
                expected_kinds: &[Kind::Grant],
                fleet_id: &grant.fleet_id,
                machine_id: &computers[0],
                now_ms: grant.issued_at_ms,
                keys: device,
                first_apply: true,
            },
        )
    };
    let verified = check(&bytes).unwrap();
    assert_eq!(verified.record, record);
    assert_eq!(verified.signer, device.signer());
    assert_eq!(verified.payload, Some(decode(&entry["payload_b64url"])));
    assert_eq!(json!(verified.digests), list["digests"]);
    let wire: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(wire["signature"], list["signature_b64url"]);
    for index in 0..list["digests"].as_array().unwrap().len() {
        let mut changed = wire.clone();
        let digest = changed["digests"][index].as_str().unwrap();
        // The last digit doesn't change the order of the list.
        let last = if digest.ends_with('0') { '1' } else { '0' };
        changed["digests"][index] = json!(format!("{}{last}", &digest[..63]));
        assert_eq!(
            check(&serde_json::to_vec(&changed).unwrap()),
            Err(Refusal::SignatureInvalid),
            "digest {index} changed"
        );
    }
}

/// Verify the vault's envelope under the same signature, as the vault does.
pub fn verify_envelope(envelope: &[u8], list: &Value, device: &Device) {
    let digests: Vec<String> = serde_json::from_value(list["digests"].clone()).unwrap();
    verify_list(
        &digests,
        &digest(envelope),
        &device.signer(),
        &decode(&list["signature_b64url"]),
        &device.public_key(),
    )
    .unwrap();
}

/// Malformed forms of a correct answer: a name, the answer's params and what
/// the refusal says. None depends on what the card holds.
pub fn malformed_answers(valid: &Value) -> Vec<(&'static str, Value, &'static str)> {
    let with = |field: &str, value: Value| {
        let mut params = valid.clone();
        params["grantListSignature"][field] = value;
        params
    };
    let digests = valid["grantListSignature"]["digests"].as_array().unwrap();
    let mut reversed = digests.clone();
    reversed.reverse();
    let mut repeated = digests.clone();
    repeated[1] = repeated[0].clone();
    let mut uppercase = digests.clone();
    uppercase[0] = json!("A".repeat(64));
    let many: Vec<_> = (0..65).map(|n| format!("{n:064x}")).collect();
    let mut not_an_object = valid.clone();
    not_an_object["grantListSignature"] = json!([]);
    let mut without_digests = valid.clone();
    without_digests["grantListSignature"]
        .as_object_mut()
        .unwrap()
        .remove("digests");
    let mut both = valid.clone();
    both["grantSignatures"] = json!([]);
    vec![
        (
            "not-an-object",
            not_an_object,
            "grantListSignature must be an object",
        ),
        (
            "unknown-member",
            with("grant_id", json!("1")),
            "grantListSignature contains an unknown member",
        ),
        (
            "malformed-signer",
            with("signer", json!("AB")),
            "grantListSignature.signer must be 64 lowercase hex",
        ),
        (
            "malformed-signature",
            with("signature_b64url", json!("AAAA")),
            "grantListSignature.signature_b64url must decode",
        ),
        (
            "digests-missing",
            without_digests,
            "grantListSignature.digests must be an array of 2 to 64 digests",
        ),
        (
            "one-digest",
            with("digests", json!(digests[..1])),
            "grantListSignature.digests must be an array of 2 to 64 digests",
        ),
        (
            "65-digests",
            with("digests", json!(many)),
            "grantListSignature.digests must be an array of 2 to 64 digests",
        ),
        (
            "uppercase-digest",
            with("digests", json!(uppercase)),
            "grantListSignature.digests must hold lowercase SHA-256 hex",
        ),
        (
            "descending-digests",
            with("digests", json!(reversed)),
            "grantListSignature.digests must be strictly ascending",
        ),
        (
            "repeated-digest",
            with("digests", json!(repeated)),
            "grantListSignature.digests must be strictly ascending",
        ),
        (
            "with-grant-signatures",
            both,
            "grantListSignature and grantSignatures exclude each other",
        ),
    ]
}

/// One call to the real handler. `reply` is the handler's body and `error` its
/// refusal, without the frame that the live connection puts around them.
pub async fn exchange(f: &Fixture, stamp: &Stamp, method: &str, params: Value) -> Value {
    match f.call(stamp, method, params.clone()).await {
        Ok(reply) => json!({"method":method,"params":params,"reply":reply}),
        Err(error) => json!({"method":method,"params":params,"error":error}),
    }
}

/// Send an answer that must be refused with this message, and check that the
/// card stays pending and that nothing was queued for the other computers.
pub async fn refused(f: &Fixture, operator: &Stamp, params: Value, message: &str) -> Value {
    let id = params["elicitationId"].as_str().unwrap().to_owned();
    let refusal = exchange(f, operator, "consent.answer", params).await;
    assert_eq!(
        refusal["error"]["code"], "elicitation_invalid_answer",
        "{refusal}"
    );
    let text = refusal["error"]["message"].as_str().unwrap();
    assert!(text.contains(message), "{message}: {refusal}");
    assert_eq!(f.stored_record(&id).state, cingulate_store::State::Pending);
    assert!(outbox(f).is_empty());
    refusal
}

/// The queued containers by grant id, with their publishing state.
pub fn outbox(f: &Fixture) -> Vec<(String, Vec<u8>, String)> {
    let sql = f.sql();
    let mut rows = sql
        .prepare("SELECT grant_id, container, state FROM grant_card_outbox ORDER BY grant_id")
        .unwrap();
    rows.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// The files of a set: each value pretty-printed, the checked-in README and the
/// checksums of both.
pub fn files(corpus: &str, values: BTreeMap<String, Value>) -> BTreeMap<String, Vec<u8>> {
    let mut files: BTreeMap<_, _> = values
        .into_iter()
        .map(|(name, value)| {
            let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
            bytes.push(b'\n');
            (name, bytes)
        })
        .collect();
    let readme = fs::read(crate::support::corpus(corpus).join("README.md")).unwrap();
    files.insert("README.md".into(), readme);
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{}  {name}\n", digest(bytes)))
        .collect();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    files
}

/// Compare a set with the handler's output, byte for byte, stray files too.
pub fn check(corpus: &str, files: &BTreeMap<String, Vec<u8>>) {
    let root = crate::support::corpus(corpus);
    let listed: BTreeSet<String> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(listed, files.keys().cloned().collect());
    for (name, bytes) in files {
        assert!(
            fs::read(root.join(name)).unwrap() == *bytes,
            "{corpus}/{name} differs from the handler's output"
        );
    }
}

/// Write the set, or only compare it when the generator runs with `--check`.
pub fn write_or_check(corpus: &str, files: BTreeMap<String, Vec<u8>>) {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(args.is_empty() || args == ["--check"]);
    if args.is_empty() {
        let root = crate::support::corpus(corpus);
        for (name, bytes) in files.iter().filter(|(name, _)| *name != "README.md") {
            fs::write(root.join(name), bytes).unwrap();
        }
    } else {
        check(corpus, &files);
    }
    println!(
        "{} {} {corpus} files",
        if args.is_empty() {
            "Generated"
        } else {
            "Checked"
        },
        files.len()
    );
}

/// What the service's module list says about the modules that check a signed
/// list: the vault, which is also the guard of every record here, and Connected
/// Devices.
#[derive(Clone, Copy)]
pub enum Modules {
    Current,
    VaultTooOld,
    ConnectedDevicesTooOld,
    Unreadable,
}

impl Modules {
    fn listed(self) -> Option<Vec<(&'static str, bool)>> {
        let (vault, connected_devices) = match self {
            Self::Current => (true, true),
            Self::VaultTooOld => (false, true),
            Self::ConnectedDevicesTooOld => (true, false),
            Self::Unreadable => return None,
        };
        Some(vec![
            ("callosum", connected_devices),
            ("cingulate", true),
            ("claustrum", vault),
        ])
    }

    pub fn catalog(self) -> Result<PermissionsCatalog, String> {
        self.catalog_with("claustrum")
    }

    /// The same with another guard in the place of the vault.
    pub fn catalog_with(self, guard: &str) -> Result<PermissionsCatalog, String> {
        let modules = self.listed().ok_or("the service didn't answer")?;
        let modules: Vec<_> = modules
            .into_iter()
            .map(|(module, capable)| {
                let module = if module == "claustrum" { guard } else { module };
                let provides = if capable {
                    vec!["signature-list/v1"]
                } else {
                    vec![]
                };
                json!({"module_id":module,"roles":[],"control_ops":[],
                    "capabilities":{"provides":provides,"requires":[],"must_never_reach":[]}})
            })
            .collect();
        Ok(PermissionsCatalog {
            list: serde_json::from_value(json!({"generation":1,"modules":modules})).unwrap(),
            complete: Some(true),
        })
    }
}

/// The cases of `signature-list-member.json` that differ only in the modules on
/// the computer, with what the served card has to say.
pub const MEMBER_CASES: [(&str, Modules, bool); 4] = [
    ("everything-up-to-date", Modules::Current, true),
    ("vault-too-old", Modules::VaultTooOld, false),
    (
        "connected-devices-too-old",
        Modules::ConnectedDevicesTooOld,
        false,
    ),
    ("module-list-unreadable", Modules::Unreadable, false),
];

/// One case of that file: which modules list `signature-list/v1`, or null
/// without a module list, and the card that an app then reads.
pub fn member_case(modules: Modules, get: Value, expected: Option<bool>) -> Value {
    let member = get["reply"].get("signatureList").cloned();
    assert_eq!(member, expected.map(Value::Bool), "{get}");
    let listed: Option<BTreeMap<_, _>> = modules.listed().map(|list| list.into_iter().collect());
    json!({"modules_with_signature_list":listed,"get":get})
}
