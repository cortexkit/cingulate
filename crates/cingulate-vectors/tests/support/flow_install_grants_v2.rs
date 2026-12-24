//! Automation installs that a device approves with one signature for all of the
//! card's permissions, with the vault's envelope for its connections.

use cingulate_statements::{Device as EnvelopeDevice, Duration, Envelope, StatementSet};

use super::*;
use list_signature::{
    decode, digest, encode, exchange, malformed_answers, member_case, record_digest, refused,
    verify_container, verify_envelope, Device, Modules, MEMBER_CASES,
};

#[path = "list_signature.rs"]
pub mod list_signature;

pub const CORPUS: &str = "flow-install-grants-v2";
const NOT_ALLOWED: &str = "grantListSignature requires a choice that approves permissions";

/// The cards of this set. The last one signs a single thing, so it keeps
/// `grantSignatures`.
pub fn cards() -> [(&'static str, Card); 4] {
    let [one_key, two_keys, _] = cases();
    let source = connect_flow_samples::source(true);
    let mut with_connection = Card::synthetic(two_keys.1);
    let [connection, ..] = connect_flow_samples::requests(&source, "connection-item")[..] else {
        panic!("the vault recorded a connection request")
    };
    let secrets = &mut with_connection.body["flow_install"]["secrets"];
    let entries = secrets.as_array_mut().unwrap();
    entries.push(fleet_statement(&connection["reply"]));
    with_connection.features = vec![SECRET, GRANTS, ENTRIES, FLEET];
    let [_, _, (_, _, vaults_own)] = fleet_cases(&source, FLEET_LOCAL);
    let [_, two_keys, _] = cases();
    [
        ("two-keys", Card::synthetic(two_keys.1)),
        ("two-keys-and-connection", with_connection),
        ("one-key-and-connection", vaults_own),
        ("one-key", Card::synthetic(one_key.1)),
    ]
}

impl Card {
    fn entries(&self) -> Vec<Value> {
        self.grants
            .iter()
            .map(|(_, g)| g.entry()["grant"].clone())
            .collect()
    }

    pub fn digests(&self) -> Vec<String> {
        self.entries().iter().map(record_digest).collect()
    }

    /// The vault's one envelope for all connections of the card, as the app
    /// builds it.
    pub fn vault_envelope(&self, device: &Device) -> Option<Envelope> {
        let entries = self.body["flow_install"]["secrets"].as_array().unwrap();
        let statements: Vec<_> = entries
            .iter()
            .filter_map(|entry| {
                let statement = entry["statement_b64url"].as_str()?;
                Some((entry["request_id"].as_str().unwrap(), statement))
            })
            .collect();
        (!statements.is_empty()).then(|| {
            let all: Vec<_> = (0..statements.len()).collect();
            let set = StatementSet::decode(statements).unwrap();
            let key = EnvelopeDevice::ApprovalKey(&device.fingerprint);
            Envelope::secret_use(&set, &all, Duration::Version, key, NOW).unwrap()
        })
    }

    /// Everything the device signs for this card, by name.
    fn signed_things(&self, envelope: Option<&Envelope>) -> Vec<(String, String)> {
        let records = self.grants.iter().zip(self.digests());
        records
            .map(|((index, _), digest)| (format!("flow_install.secrets[{index}].grant"), digest))
            .chain(envelope.map(|e| ("vault_envelope".to_owned(), e.sha256())))
            .collect()
    }

    /// A store of its own on a computer with these modules.
    async fn store(&self, modules: Modules) -> Fixture {
        let f = fixture_on(true, self.this_computer).await;
        let connected_devices = ConnectedDevices {
            available: true,
            this_computer: self.this_computer,
        };
        f.handler
            .set_permissions_runtime(Arc::new(Computer(modules, connected_devices)));
        f
    }

    pub async fn file(&self) -> (Fixture, String) {
        let f = self.store(Modules::Current).await;
        let id = f.request(&basal(), self.body.clone()).await;
        (f, id)
    }

    pub fn choose(&self, id: &str, choice: &str) -> Value {
        answer_with(id, choice, None, &self.features)
    }

    pub fn approve(&self, id: &str, device: &Device, digests: &[String]) -> Value {
        let mut params = self.choose(id, self.approve);
        params["grantListSignature"] = device.sign_list(digests);
        params
    }

    pub fn approve_each(&self, id: &str, scalar: u8) -> Value {
        let mut params = self.choose(id, self.approve);
        let grants = self.grants.iter();
        params["grantSignatures"] = grants.map(|(_, grant)| grant.sign(scalar).0).collect();
        params
    }
}

struct Computer(Modules, ConnectedDevices);

#[async_trait]
impl PermissionsRuntime for Computer {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        self.0.catalog()
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        self.1.call(module, method, params).await
    }
}

pub fn routes() -> [(&'static str, Stamp, u8); 3] {
    operator_routes().map(|(route, operator, scalar, _)| (route, operator, scalar))
}

/// Approve and read what the filer reads. With a connection on the card, the
/// app sends the vault's part first, under the same signature.
async fn approved(card: &Card, operator: &Stamp, device: &Device, each: Option<u8>) -> Value {
    let (f, id) = card.file().await;
    let envelope = card.vault_envelope(device);
    let things = card.signed_things(envelope.as_ref());
    let digests: Vec<_> = things.iter().map(|(_, digest)| digest.clone()).collect();
    let params = match each {
        Some(scalar) => card.approve_each(&id, scalar),
        None => card.approve(&id, device, &digests),
    };
    let answer = exchange(&f, operator, "consent.answer", params.clone()).await;
    assert_eq!(answer["reply"]["ok"], true, "{answer}");
    assert_eq!(answer["reply"]["alreadyAnswered"], false);
    let read = exchange(&f, &basal(), "consent.get", json!({"elicitation_id":id})).await;
    let containers = read["reply"]["grant_containers"].as_array().unwrap();
    assert_eq!(containers.len(), card.grants.len());
    let queued = outbox(&f);
    assert_eq!(queued.len(), containers.len());
    let list = &params["grantListSignature"];
    for ((container, (_, grant)), entry) in containers.iter().zip(&card.grants).zip(card.entries())
    {
        assert_eq!(container["request_id"], grant.request_id);
        assert_eq!(container["grant_id"], grant.record.id);
        let encoded = &container["container_b64url"];
        let row = queued.iter().find(|row| container["grant_id"] == row.0);
        assert_eq!(row.unwrap().1, decode(encoded));
        if each.is_some() {
            assert_container(encoded, grant, &params["grantSignatures"][0]);
        } else {
            verify_container(encoded, &entry, list, device);
        }
    }
    let again = f.ok(operator, "consent.answer", params.clone()).await;
    assert_eq!(again["alreadyAnswered"], true, "{again}");
    let mut value = json!({"answer":answer,"filer_get":read});
    if let Some(envelope) = &envelope {
        verify_envelope(envelope.bytes(), list, device);
        let text: Value = serde_json::from_slice(envelope.bytes()).unwrap();
        value["vault_part"] = json!({
            "note":"An example of the call that the app sends to the vault before the answer. Approvals never sees it, so there is no reply here.",
            "envelope":text,
            "call":{"method":"secret.approve","params":{
                "envelope_b64url":envelope.b64url(),
                "digests":list["digests"],
                "signature_b64url":list["signature_b64url"],
            }},
        });
    }
    value
}

async fn read(f: &Fixture, card: &Card, id: &str) -> Value {
    let params = json!({"elicitationId":id,"clientFeatures":card.features});
    exchange(f, &grant_card::phone(), "consent.get", params).await
}

/// What the card says about one signature, by the modules on the computer.
async fn member(card: &Card, one_key: &Card) -> Value {
    let mut cases = serde_json::Map::new();
    for (name, modules, expected) in MEMBER_CASES {
        let f = card.store(modules).await;
        let id = f.request(&basal(), card.body.clone()).await;
        let get = read(&f, card, &id).await;
        cases.insert(name.into(), member_case(modules, get, Some(expected)));
    }
    let device = Device::p256(7);
    let (f, id) = card.file().await;
    let envelope = card.vault_envelope(&device).unwrap().sha256();
    let digests = [&card.digests()[..], &[envelope]].concat();
    let answer = card.approve(&id, &device, &digests);
    let answered = f.ok(&grant_card::phone(), "consent.answer", answer).await;
    assert_eq!(answered["ok"], true, "{answered}");
    let settled = member_case(Modules::Current, read(&f, card, &id).await, None);
    cases.insert("settled".into(), settled);
    let (f, id) = one_key.file().await;
    let one = member_case(Modules::Current, read(&f, one_key, &id).await, None);
    cases.insert("one-signed-thing".into(), one);
    Value::Object(cases)
}

async fn served(card: &Card, each: bool) -> Value {
    let f = card.store(Modules::Current).await;
    let filing = exchange(&f, &basal(), "consent.request", card.body.clone()).await;
    let id = filing["reply"]["elicitation_id"].as_str().unwrap();
    let phone = grant_card::phone();
    let get = read(&f, card, id).await;
    let member = get["reply"].get("signatureList");
    assert_eq!(member, (!each).then_some(&json!(true)));
    let served = get["reply"]["flowInstall"]["secrets"].as_array().unwrap();
    let filed = card.body["flow_install"]["secrets"].as_array().unwrap();
    assert_eq!(served.len(), filed.len());
    let mut approvals = serde_json::Map::new();
    for (route, operator, scalar) in routes() {
        let device = Device::p256(scalar);
        let approval = approved(card, &operator, &device, each.then_some(scalar)).await;
        approvals.insert(route.into(), approval);
    }
    let decline = card.choose(id, "decline");
    let answer = exchange(&f, &phone, "consent.answer", decline).await;
    assert_eq!(answer["reply"]["ok"], true, "{answer}");
    let read = exchange(&f, &basal(), "consent.get", json!({"elicitation_id":id})).await;
    assert_eq!(read["reply"]["answered_choice_id"], "decline");
    assert!(read["reply"].get("grant_containers").is_none());
    assert!(outbox(&f).is_empty());
    json!({
        "filing":filing,
        "get":get,
        "approve":approvals,
        "decline":{"answer":answer,"filer_get":read},
    })
}

async fn refusals(cards: &[(&'static str, Card); 4]) -> Value {
    let phone = grant_card::phone();
    let device = Device::p256(7);
    let [(_, two_keys), (_, with_connection), _, (_, one_key)] = cards;
    let foreign = digest(b"not on this card");
    let other = digest(b"another thing that is not on this card");
    let mut cases = serde_json::Map::new();

    let (f, id) = two_keys.file().await;
    let digests = two_keys.digests();
    let approve = |digests: &[String]| two_keys.approve(&id, &device, digests);
    let valid = approve(&digests);
    let mut decline = two_keys.choose(&id, "decline");
    decline["grantListSignature"] = valid["grantListSignature"].clone();
    let mut answers = malformed_answers(&valid);
    answers.extend([
        (
            "digest-of-a-record-missing",
            approve(&[digests[0].clone(), foreign.clone()]),
            "grantListSignature.digests must hold the digest of every record",
        ),
        (
            "digest-of-no-record",
            approve(&[&digests[..], std::slice::from_ref(&foreign)].concat()),
            "grantListSignature.digests holds a digest that is not of a record",
        ),
        ("on-a-decline", decline, NOT_ALLOWED),
    ]);
    for (name, params, message) in answers {
        cases.insert(name.into(), refused(&f, &phone, params, message).await);
    }

    let (f, id) = with_connection.file().await;
    let digests = with_connection.digests();
    for (name, digests) in [
        ("envelope-digest-missing", digests.clone()),
        (
            "two-digests-besides-the-records",
            [&digests[..], &[foreign.clone(), other]].concat(),
        ),
    ] {
        let params = with_connection.approve(&id, &device, &digests);
        let message =
            "grantListSignature.digests must hold exactly one digest besides the records'";
        cases.insert(name.into(), refused(&f, &phone, params, message).await);
    }

    let source = connect_flow_samples::source(true);
    let [(_, _, connection_only), ..] = fleet_cases(&source, FLEET_LOCAL);
    for (name, card, digests) in [
        ("on-a-card-with-one-key", one_key, one_key.digests()),
        (
            "on-a-card-with-only-a-connection",
            &connection_only,
            vec![digest(b"envelope")],
        ),
    ] {
        let (f, id) = card.file().await;
        let params = card.approve(
            &id,
            &device,
            &[&digests[..], std::slice::from_ref(&foreign)].concat(),
        );
        cases.insert(name.into(), refused(&f, &phone, params, NOT_ALLOWED).await);
    }
    Value::Object(cases)
}

async fn both_forms(card: &Card) -> Value {
    let phone = grant_card::phone();
    let mut cases = serde_json::Map::new();
    for (name, list_first) in [
        ("grant-signatures-after-the-list", true),
        ("the-list-after-grant-signatures", false),
    ] {
        let (f, id) = card.file().await;
        let list = card.approve(&id, &Device::p256(7), &card.digests());
        let each = card.approve_each(&id, 7);
        let (first, second) = if list_first {
            (list, each)
        } else {
            (each, list)
        };
        let stored = f.ok(&phone, "consent.answer", first.clone()).await;
        assert_eq!(stored["ok"], true, "{stored}");
        let queued = outbox(&f);
        let other = exchange(&f, &phone, "consent.answer", second).await;
        assert_eq!(other["reply"]["ok"], false, "{other}");
        assert_eq!(other["reply"]["code"], "conflict");
        let again = f.ok(&phone, "consent.answer", first).await;
        assert_eq!(again["alreadyAnswered"], true, "{again}");
        assert_eq!(outbox(&f), queued);
        cases.insert(name.into(), other);
    }
    Value::Object(cases)
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let cards = cards();
    let mut values = BTreeMap::new();
    let mut inputs = serde_json::Map::new();
    let rsa = Device::rsa();
    for (name, card) in &cards {
        let each = *name == "one-key";
        values.insert(format!("{name}.json"), served(card, each).await);
        if each {
            continue;
        }
        let mut signed = serde_json::Map::new();
        let mut add = |route: &str, device: &Device| {
            let envelope = card.vault_envelope(device);
            let mut input = device.signing_input(&card.signed_things(envelope.as_ref()));
            if let Some(envelope) = envelope {
                input["vault_envelope_b64url"] = json!(encode(envelope.bytes()));
            }
            signed.insert(route.into(), input);
        };
        for (route, _, scalar) in routes() {
            add(route, &Device::p256(scalar));
        }
        if *name == "two-keys-and-connection" {
            add("paired-desktop-rsa", &rsa);
        }
        inputs.insert((*name).into(), Value::Object(signed));
    }
    values.insert("signing-input.json".into(), Value::Object(inputs));
    let (name, card) = &cards[1];
    let answer = approved(card, &grant_card::paired_desktop(), &rsa, None).await;
    values.insert(
        "rsa-answer.json".into(),
        json!({"card":name,"paired-desktop-rsa":answer}),
    );
    values.insert(
        "signature-list-member.json".into(),
        member(&cards[1].1, &cards[3].1).await,
    );
    values.insert("both-forms.json".into(), both_forms(&cards[0].1).await);
    values.insert("refusals.json".into(), refusals(&cards).await);
    list_signature::files(CORPUS, values)
}
