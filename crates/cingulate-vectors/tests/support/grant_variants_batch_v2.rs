//! Batch cards that a device approves with one signature for all records.

use std::{fs, path::Path, sync::Arc};

use async_trait::async_trait;
use ck_cingulate::{
    PermissionsCallError, PermissionsCatalog, PermissionsRuntime, ResolvedAgent, Resolver, Stamp,
};
use cortexkit_fleet_records::MAX_CONTAINER_BYTES;

use super::{super::*, features, filing, inputs, FEATURE};
use list_signature::{
    decode, digest, exchange, malformed_answers, member_case, outbox, record_digest, refused,
    verify_container, Device, Modules, MEMBER_CASES,
};

pub(crate) use crate::list_signature;

pub const CORPUS: &str = "grant-card-batch-v2";
/// When the vault filed the card with six records.
const SWITCH_FILED_AT_MS: i64 = 1_794_355_300_123;
/// When Service Connections filed its card.
const PLUGINS_FILED_AT_MS: i64 = 1_800_000_060_000;

/// A card, and the time at which it is filed and answered.
pub struct Card {
    pub name: &'static str,
    pub filing: Value,
    at_ms: i64,
    /// The module that files the card and applies its records.
    guard: &'static str,
}

impl Card {
    /// Two records of different kinds: an agent's secret and an automation's.
    pub fn two() -> Self {
        let records = filing()["grant"]["records"].clone();
        Self::of("two-records", vec![records[0].clone(), records[2].clone()])
    }

    /// The vault's own filing, with names, when a person switches to secrets on
    /// all computers: one agent and five automations keep what they can use.
    pub fn six() -> Self {
        let file = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../ck-cingulate/tests/fixtures/claustrum-grant-subject-names-v1")
            .join("secrets-switch-consent-request.json");
        Self {
            name: "six-records",
            filing: serde_json::from_slice(&fs::read(file).unwrap()).unwrap(),
            at_ms: SWITCH_FILED_AT_MS,
            guard: "claustrum",
        }
    }

    /// Service Connections' own filing when a computer joins the person's others:
    /// one agent keeps an address that it may write to without asking, another one a
    /// plugin and a tool that it may use without asking.
    pub fn plugins() -> Self {
        Self::of_service_connections("card-three.json")
    }

    fn of_service_connections(file: &str) -> Self {
        let recorded = of_service_connections(file);
        Self {
            name: "plugins",
            filing: recorded["request"]["params"].clone(),
            at_ms: PLUGINS_FILED_AT_MS,
            guard: "plexus",
        }
    }

    /// Its longest filing: 64 permissions, one record each.
    pub fn most() -> Self {
        Self::of_service_connections("card-most.json")
    }

    /// A card with this many small records.
    pub fn many(count: usize) -> Self {
        let [record, ..] = inputs();
        let records = (0..count).map(|index| {
            let mut input = record.clone();
            input.grant_id = format!("{index:032x}");
            entry(input, DELIVERY)
        });
        Self::of("many-records", records.collect())
    }

    fn of(name: &'static str, records: Vec<Value>) -> Self {
        Self {
            name,
            filing: json!({"kind":"grant","grant":{"records":records}}),
            at_ms: NOW as i64,
            guard: "claustrum",
        }
    }

    fn filer(&self) -> Stamp {
        grant_card::filer(self.guard)
    }

    pub fn records(&self) -> &[Value] {
        self.filing["grant"]["records"].as_array().unwrap()
    }

    pub fn digests(&self) -> Vec<String> {
        self.records().iter().map(record_digest).collect()
    }

    fn signed_things(&self) -> Vec<(String, String)> {
        let digests = self.digests().into_iter().enumerate();
        digests
            .map(|(index, digest)| (format!("grant.records[{index}]"), digest))
            .collect()
    }

    /// A store of its own for this card, at the time of its filing.
    async fn store(&self) -> Fixture {
        self.store_with(Modules::Current).await
    }

    async fn store_with(&self, modules: Modules) -> Fixture {
        let f = Fixture::open_with_resolver(
            Some(LOCAL),
            cingulate_store::CHANGE_LOG_ROWS,
            Arc::new(Directory),
        )
        .await;
        f.clock.set(self.at_ms);
        f.handler
            .set_permissions_runtime(Arc::new(Computer(modules, self.guard)));
        f
    }

    pub async fn file(&self) -> (Fixture, String) {
        let f = self.store().await;
        let id = f.request(&self.filer(), self.filing.clone()).await;
        (f, id)
    }

    /// The approval with one signature over these digests.
    pub fn approve(&self, id: &str, device: &Device, digests: &[String]) -> Value {
        let mut params = choose(id, "approve");
        params["grantListSignature"] = device.sign_list(digests);
        params
    }

    /// The older form, one signature for each record, used to check refusals
    /// and repeated answers.
    pub fn approve_each(&self, id: &str, scalar: u8) -> Value {
        let mut params = choose(id, "approve");
        params["grantSignatures"] = self
            .records()
            .iter()
            .map(|entry| signature(entry, [scalar; 32]))
            .collect();
        params
    }
}

/// The modules on this computer. Connected Devices names it, so the served
/// cards are readable.
struct Computer(Modules, &'static str);

#[async_trait]
impl PermissionsRuntime for Computer {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        self.0.catalog_with(self.1)
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        // An answer also asks for the device's name. This set is older than that.
        if method == "callosum.device_names" {
            return Err(PermissionsCallError::Refused("unknown_method".into()));
        }
        assert_eq!((module, method), ("callosum", "callosum.computers_read"));
        let [this, others @ ..] = &params["machine_ids"].as_array().unwrap()[..] else {
            panic!("every card names a computer: {params}")
        };
        let computer = |machine_id: &Value, name: &str| json!({"machine_id":machine_id,"fingerprint":"78".repeat(32),"name":name});
        let others: Vec<_> = others.iter().map(|id| computer(id, "Laptop")).collect();
        Ok(json!({"self":computer(this, "Study computer"),"computers":others}))
    }
}

/// Names the agents.
struct Directory;

#[async_trait]
impl Resolver for Directory {
    async fn resolve(&self, agent: &str) -> Result<Option<ResolvedAgent>, String> {
        let known = matches!(
            agent,
            "agent-A" | "agent_example_a" | "agent_cedar" | "agent_birch"
        );
        let name = if agent == "agent_birch" {
            "Birch"
        } else {
            "Cedar"
        };
        Ok(known.then(|| ResolvedAgent {
            name: Some(name.into()),
            retired: false,
        }))
    }
}

pub fn choose(id: &str, choice: &str) -> Value {
    json!({"elicitationId":id,"clientFeatures":features(FEATURE),"choiceId":choice})
}

/// The paired phone, the paired desktop and the trusted local desktop, each
/// with its own approval key.
pub fn routes() -> [(&'static str, Stamp, Device); 3] {
    [
        ("paired-phone", grant_card::phone(), Device::p256(7)),
        (
            "paired-desktop",
            grant_card::paired_desktop(),
            Device::p256(17),
        ),
        ("local-desktop", grant_card::desktop(), Device::p256(27)),
    ]
}

/// Approve with one signature, send the same answer again, and read what the
/// filer reads. Every container must verify under the device's key.
async fn approved(card: &Card, operator: &Stamp, device: &Device) -> Value {
    let (f, id) = card.file().await;
    let params = card.approve(&id, device, &card.digests());
    let answer = exchange(&f, operator, "consent.answer", params.clone()).await;
    assert_eq!(answer["reply"]["ok"], true, "{answer}");
    assert_eq!(answer["reply"]["alreadyAnswered"], false);
    let read = exchange(
        &f,
        &card.filer(),
        "consent.get",
        json!({"elicitation_id":id}),
    )
    .await;
    let containers = read["reply"]["grant_containers"].as_array().unwrap();
    assert_eq!(containers.len(), card.records().len());
    let queued = outbox(&f);
    assert_eq!(queued.len(), containers.len());
    let list = &params["grantListSignature"];
    for (container, entry) in containers.iter().zip(card.records()) {
        verify_container(&container["container_b64url"], entry, list, device);
        let bytes = decode(&container["container_b64url"]);
        assert!(bytes.len() <= MAX_CONTAINER_BYTES);
        let row = queued.iter().find(|row| container["grant_id"] == row.0);
        assert_eq!(row.unwrap().1, bytes);
    }
    let again = f.ok(operator, "consent.answer", params).await;
    assert_eq!(again["alreadyAnswered"], true, "{again}");
    json!({"answer":answer,"filer_get":read})
}

async fn read(f: &Fixture, id: &str) -> Value {
    let params = json!({"elicitationId":id,"clientFeatures":features(FEATURE)});
    exchange(f, &grant_card::phone(), "consent.get", params).await
}

/// What the card says about one signature, by the modules on the computer.
async fn member(card: &Card) -> Value {
    let mut cases = serde_json::Map::new();
    for (name, modules, expected) in MEMBER_CASES {
        let f = card.store_with(modules).await;
        let id = f.request(&guards(), card.filing.clone()).await;
        let get = read(&f, &id).await;
        cases.insert(name.into(), member_case(modules, get, Some(expected)));
    }
    let (f, id) = card.file().await;
    let answer = card.approve(&id, &Device::p256(7), &card.digests());
    let answered = f.ok(&grant_card::phone(), "consent.answer", answer).await;
    assert_eq!(answered["ok"], true, "{answered}");
    let settled = member_case(Modules::Current, read(&f, &id).await, None);
    cases.insert("settled".into(), settled);
    let (filing, ..) = one_record(false);
    let f = card.store().await;
    let id = f.request(&guards(), filing).await;
    let one = member_case(Modules::Current, read(&f, &id).await, None);
    cases.insert("one-signed-thing".into(), one);
    Value::Object(cases)
}

/// The longest card as an app reads it, with its approval. What the filer reads
/// afterwards has over half a megabyte, because each container names every digest,
/// so it's checked and not recorded.
async fn longest() -> Value {
    let card = Card::most();
    let (f, id) = card.file().await;
    let get = read(&f, &id).await;
    let records = get["reply"]["grant"]["records"].as_array().unwrap();
    assert_eq!(records.len(), 64);
    let approval = approved(&card, &grant_card::phone(), &Device::p256(7)).await;
    json!({"get":get,"answer":approval["answer"]})
}

async fn served(card: &Card) -> Value {
    let f = card.store().await;
    let filing = exchange(&f, &card.filer(), "consent.request", card.filing.clone()).await;
    let id = filing["reply"]["elicitation_id"].as_str().unwrap();
    let get = read(&f, id).await;
    assert_eq!(get["reply"]["signatureList"], true);
    let records = get["reply"]["grant"]["records"].as_array().unwrap();
    assert_eq!(records.len(), card.records().len());
    let mut approvals = serde_json::Map::new();
    for (route, operator, device) in routes() {
        approvals.insert(route.into(), approved(card, &operator, &device).await);
    }
    let answer = exchange(
        &f,
        &grant_card::phone(),
        "consent.answer",
        choose(id, "decline"),
    )
    .await;
    assert_eq!(answer["reply"]["ok"], true, "{answer}");
    let read = exchange(
        &f,
        &card.filer(),
        "consent.get",
        json!({"elicitation_id":id}),
    )
    .await;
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

/// A file of Service Connections' samples.
fn of_service_connections(file: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../ck-cingulate/tests/fixtures/service-keep-permissions-v1")
        .join(file);
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

/// The person took one of the permissions away while the card was open. The module
/// files the card again under its `dedup_key` with what is left, and the other
/// permissions keep their records. The person can approve the new card.
async fn filed_again(card: &Card) -> Value {
    let phone = grant_card::phone();
    let (f, id) = card.file().await;
    f.clock.set(card.at_ms + 60_000);
    let left = Card::of_service_connections("card-after-one-ended.json");
    let filing = exchange(&f, &card.filer(), "consent.request", left.filing.clone()).await;
    let again = filing["reply"]["elicitation_id"].as_str().unwrap();
    assert_ne!(again, id);
    let params = json!({"clientFeatures":features(FEATURE)});
    let list = exchange(&f, &phone, "consent.list_pending", params).await;
    let open = list["reply"]["records"].as_array().unwrap();
    assert_eq!(open.len(), 1, "{list}");
    assert_eq!(open[0]["elicitationId"], again);

    let device = Device::p256(7);
    let answer = left.approve(again, &device, &left.digests());
    let answer = exchange(&f, &phone, "consent.answer", answer).await;
    assert_eq!(answer["reply"]["ok"], true, "{answer}");
    let read = exchange(
        &f,
        &card.filer(),
        "consent.get",
        json!({"elicitation_id":again}),
    )
    .await;
    let containers = read["reply"]["grant_containers"].as_array().unwrap();
    assert_eq!(containers.len(), left.records().len());
    assert_eq!(outbox(&f).len(), left.records().len());
    json!({"filing":filing,"list_pending":list,"answer":answer,"filer_get":read})
}

/// What Service Connections reads after an approval has the same members as in its
/// own samples, which it wrote by the contract.
fn read_as_expected(filer_get: &Value) {
    let expected = &of_service_connections("answer-three.json")["reply"];
    let real = &filer_get["reply"];
    for member in ["answered_choice_id", "kind", "state", "grant"] {
        assert_eq!(real[member], expected[member], "{member}");
    }
    let containers = |reply: &Value| -> Vec<(Value, Vec<String>, Value)> {
        let containers = reply["grant_containers"].as_array().unwrap();
        containers
            .iter()
            .map(|entry| {
                let members = entry.as_object().unwrap().keys().cloned().collect();
                let container: Value =
                    serde_json::from_slice(&decode(&entry["container_b64url"])).unwrap();
                let signed = json!([
                    container["record"],
                    container["payload"],
                    container["digests"]
                ]);
                (entry["grant_id"].clone(), members, signed)
            })
            .collect()
    };
    assert_eq!(containers(real), containers(expected));
}

/// The open cards as an app reads them, with and without the feature for a card with
/// several records.
async fn lists(card: &Card) -> Value {
    let (f, id) = card.file().await;
    let mut lists = serde_json::Map::new();
    for (name, feature, shown) in [
        ("an_app_that_knows_the_card", FEATURE, 1),
        ("an_older_app", "grant-card-alternatives", 0),
    ] {
        let params = json!({"clientFeatures":features(feature)});
        let list = exchange(&f, &grant_card::phone(), "consent.list_pending", params).await;
        let records = list["reply"]["records"].as_array().unwrap();
        assert_eq!(records.len(), shown, "{list}");
        assert!(records.iter().all(|record| record["elicitationId"] == id));
        lists.insert(name.into(), list);
    }
    Value::Object(lists)
}

/// Per-record signatures are refused while the card is pending.
async fn both_forms(card: &Card) -> Value {
    let phone = grant_card::phone();
    let mut cases = serde_json::Map::new();

    let (f, id) = card.file().await;
    let refusal = refused(&f, &phone, card.approve_each(&id, 7), "grantListSignature").await;
    assert!(
        refusal["error"]["message"]
            .as_str()
            .unwrap()
            .contains("app has to be updated"),
        "{refusal}"
    );
    cases.insert("grant-signatures-on-a-pending-card".into(), refusal);

    Value::Object(cases)
}

/// A card of the grant kind whose choice signs one record.
fn one_record(alternative: bool) -> (Value, String, String) {
    let [input, ..] = inputs();
    let record = entry(input.clone(), DELIVERY);
    let digest = record_digest(&record);
    if alternative {
        let choice = format!("grant:{}", input.grant_id);
        let grant = json!({"alternatives":[record]});
        (json!({"kind":"grant","grant":grant}), choice, digest)
    } else {
        (
            json!({"kind":"grant","grant":record}),
            "approve".into(),
            digest,
        )
    }
}

async fn refusals() -> Value {
    let phone = grant_card::phone();
    let device = Device::p256(7);
    let card = Card::two();
    let (f, id) = card.file().await;
    let digests = card.digests();
    let foreign = digest(b"not on this card");
    let mut cases = serde_json::Map::new();
    let valid = card.approve(&id, &device, &digests);
    let mut decline = choose(&id, "decline");
    decline["grantListSignature"] = valid["grantListSignature"].clone();
    let mut answers = malformed_answers(&valid);
    answers.extend([
        (
            "digest-of-a-record-missing",
            card.approve(&id, &device, &[digests[0].clone(), foreign.clone()]),
            "grantListSignature.digests must hold the digest of every record",
        ),
        (
            "digest-of-no-record",
            card.approve(
                &id,
                &device,
                &[&digests[..], std::slice::from_ref(&foreign)].concat(),
            ),
            "grantListSignature.digests holds a digest that is not of a record",
        ),
        (
            "on-a-decline",
            decline,
            "grantListSignature requires a choice that approves permissions",
        ),
    ]);
    for (name, params, message) in answers {
        let refusal = refused(&f, &phone, params, message).await;
        cases.insert(name.into(), refusal);
    }
    for (name, alternative) in [
        ("on-a-card-with-one-record", false),
        ("on-alternatives", true),
    ] {
        let (filing, choice, digest) = one_record(alternative);
        let f = fixture().await;
        let id = f.request(&guards(), filing).await;
        let mut params = choose(&id, &choice);
        params["clientFeatures"] = features("grant-card-alternatives");
        params["grantListSignature"] = device.sign_list(&[digest, foreign.clone()]);
        let message = "grantListSignature requires a choice that approves permissions";
        cases.insert(name.into(), refused(&f, &phone, params, message).await);
    }
    Value::Object(cases)
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let cards = [Card::two(), Card::six()];
    let mut values = BTreeMap::new();
    let mut inputs = serde_json::Map::new();
    for card in &cards {
        values.insert(format!("{}.json", card.name), served(card).await);
        let mut devices = serde_json::Map::new();
        for (route, _, device) in routes() {
            devices.insert(route.into(), device.signing_input(&card.signed_things()));
        }
        inputs.insert(card.name.into(), Value::Object(devices));
    }
    let plugins = Card::plugins();
    let mut sample = served(&plugins).await;
    for route in sample["approve"].as_object().unwrap().values() {
        read_as_expected(&route["filer_get"]);
    }
    sample["list_pending"] = lists(&plugins).await;
    sample["filed_again"] = filed_again(&plugins).await;
    values.insert("plugins.json".into(), sample);
    values.insert("most-records.json".into(), longest().await);
    let rsa = Device::rsa();
    inputs[cards[0].name]["paired-desktop-rsa"] = rsa.signing_input(&cards[0].signed_things());
    values.insert("signing-input.json".into(), Value::Object(inputs));
    let answer = approved(&cards[0], &grant_card::paired_desktop(), &rsa).await;
    values.insert(
        "rsa-answer.json".into(),
        json!({"card":cards[0].name,"paired-desktop-rsa":answer}),
    );
    values.insert("signature-list-member.json".into(), member(&cards[0]).await);
    values.insert("both-forms.json".into(), both_forms(&cards[0]).await);
    values.insert("refusals.json".into(), refusals().await);
    list_signature::files(CORPUS, values)
}
