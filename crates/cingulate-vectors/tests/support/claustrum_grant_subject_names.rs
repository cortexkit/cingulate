//! Cards the vault files with display names beside the signed records.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ck_cingulate::{ResolvedAgent, Resolver};
use cortexkit_fleet_records::Record;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{grant_card, grant_card_v2, support::Fixture};

const MIGRATION: &str = "migration-consent-request.json";
const PROPOSAL: &str = "proposal-consent-request.json";
const SECRETS_SWITCH: &str = "secrets-switch-consent-request.json";
/// The samples were filed at this time, before their signed delivery deadline.
const FILED_AT_MS: i64 = 1_794_355_300_123;

fn sample_bytes(name: &str) -> Vec<u8> {
    let path: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../ck-cingulate/tests/fixtures/claustrum-grant-subject-names-v1")
        .join(name);
    fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

#[test]
fn vault_name_samples_match_producer_checksums() {
    let checksums = [MIGRATION, PROPOSAL, SECRETS_SWITCH]
        .map(|name| format!("{:x}  {name}\n", Sha256::digest(sample_bytes(name))))
        .concat();
    assert_eq!(checksums.as_bytes(), sample_bytes("SHA256SUMS"));
}

struct Directory;

#[async_trait]
impl Resolver for Directory {
    async fn resolve(&self, agent: &str) -> Result<Option<ResolvedAgent>, String> {
        let name = match agent {
            "agent_example_a" => "Cedar",
            "agent_example_b" => "Birch",
            _ => return Ok(None),
        };
        Ok(Some(ResolvedAgent {
            name: Some(name.into()),
            retired: false,
        }))
    }
}

fn decode(entry: &Value, key: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD
        .decode(entry[key].as_str().unwrap())
        .unwrap()
}

/// Every filed row must be readable by a person: a bot or saved key shows the
/// vault's name, a Fonso its own, and a secret the name in the signed payload.
#[tokio::test]
async fn vault_cards_show_names_and_replay_through_phone_approval() {
    for name in [MIGRATION, PROPOSAL, SECRETS_SWITCH] {
        let filing: Value = serde_json::from_slice(&sample_bytes(name)).unwrap();
        let names: BTreeMap<String, String> =
            serde_json::from_value(filing["grant"]["subject_names"].clone()).unwrap();
        let entries = match filing["grant"].get("records") {
            Some(records) => records.as_array().unwrap().clone(),
            None => vec![filing["grant"].clone()],
        };
        let fixture = Fixture::open_with_resolver(
            Some("0000000000000000000000000000000a"),
            cingulate_store::CHANGE_LOG_ROWS,
            Arc::new(Directory),
        )
        .await;
        fixture.clock.set(FILED_AT_MS);
        let vault = grant_card::filer("claustrum");
        let phone = grant_card::phone();
        let features = json!([
            "grant-card",
            "grant-card-groups",
            "grant-card-secrets",
            "grant-card-batch"
        ]);

        let filed = fixture
            .call(&vault, "consent.request", filing.clone())
            .await
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        let id = filed["elicitation_id"].as_str().unwrap();
        let get = json!({"elicitationId":id,"clientFeatures":features});
        let card = fixture.call(&phone, "consent.get", get).await.unwrap();
        assert!(card["grant"].get("subject_names").is_none(), "{name}");
        let served = match card["grant"].get("records") {
            Some(records) => records.as_array().unwrap().clone(),
            None => vec![card["grant"].clone()],
        };
        assert_eq!(served.len(), entries.len(), "{name}");

        let mut signatures = vec![];
        let mut named = 0;
        for (entry, served) in entries.iter().zip(&served) {
            let payload: Value = serde_json::from_slice(&decode(entry, "payload_b64url")).unwrap();
            let rows = served["card"]["rows"].as_array().unwrap();
            assert_eq!(rows.len(), payload["rows"].as_array().unwrap().len());
            for (row, raw) in rows.iter().zip(payload["rows"].as_array().unwrap()) {
                let subject = raw["subject"]["id"].as_str().unwrap();
                match names.get(subject) {
                    Some(expected) => {
                        named += 1;
                        assert_eq!(row["subject"]["name"], json!(expected), "{name}");
                        assert_eq!(row["subject"]["name_source"], "guard", "{name}");
                    }
                    None => {
                        assert_eq!(
                            raw["subject"]["kind"], "secret",
                            "{name}: unnamed {subject}"
                        );
                        assert_eq!(
                            row["subject"]["name"],
                            format!("Secret {subject}"),
                            "{name}"
                        );
                    }
                }
                let expected = match raw["holder"]["agent_id"].as_str() {
                    Some("agent_example_a") => ("Cedar", "directory"),
                    Some("agent_example_b") => ("Birch", "directory"),
                    Some(id) => (id, "unknown"),
                    None => continue,
                };
                assert_eq!(row["holder"]["name"], expected.0, "{name}");
                assert_eq!(row["holder"]["name_source"], expected.1, "{name}");
            }
            let record = Record::decode(&decode(entry, "record_b64url")).unwrap();
            signatures.push(grant_card_v2::sign(&record, true));
        }
        assert!(named > 0, "{name}");

        let mut answer = match signatures.as_slice() {
            [(signer, _, signature)] => grant_card::approval(id, signer, signature),
            _ => {
                let signatures = entries.iter().zip(&signatures);
                let signatures: Vec<_> = signatures
                    .map(|(entry, (signer, _, signature))| {
                        let record: Value =
                            serde_json::from_slice(&decode(entry, "record_b64url")).unwrap();
                        json!({
                            "grant_id":record["id"],
                            "signer":signer,
                            "signature_b64url":URL_SAFE_NO_PAD.encode(signature),
                        })
                    })
                    .collect();
                json!({"elicitationId":id,"choiceId":"approve","grantSignatures":signatures})
            }
        };
        answer["clientFeatures"] = features;
        let approved = fixture
            .call(&phone, "consent.answer", answer)
            .await
            .unwrap();
        assert_eq!(approved["ok"], true, "{name}: {approved}");

        let read = fixture
            .call(&vault, "consent.get", json!({"elicitation_id":id}))
            .await
            .unwrap();
        assert_eq!(read["grant"], filing["grant"], "{name}");
        assert_eq!(read["answered_choice_id"], "approve", "{name}");
    }
}

/// Apps have a page for several records only when they keep existing access.
#[tokio::test]
async fn batch_that_grants_new_access_is_refused_at_filing() {
    let mut filing: Value = serde_json::from_slice(&sample_bytes(SECRETS_SWITCH)).unwrap();
    for entry in filing["grant"]["records"].as_array_mut().unwrap() {
        let mut payload: Value = serde_json::from_slice(&decode(entry, "payload_b64url")).unwrap();
        assert_eq!(payload["decision"], "keep_existing");
        payload["decision"] = json!("use");
        let payload = serde_jcs::to_vec(&payload).unwrap();
        let mut record: Value = serde_json::from_slice(&decode(entry, "record_b64url")).unwrap();
        record["payload_digest"] = json!(format!("{:x}", Sha256::digest(&payload)));
        *entry = json!({
            "payload_b64url": URL_SAFE_NO_PAD.encode(payload),
            "record_b64url": URL_SAFE_NO_PAD.encode(serde_jcs::to_vec(&record).unwrap()),
        });
    }
    let fixture = Fixture::open(Some("0000000000000000000000000000000a")).await;
    fixture.clock.set(FILED_AT_MS);
    let refused = fixture
        .call(&grant_card::filer("claustrum"), "consent.request", filing)
        .await
        .unwrap_err();
    assert_eq!(refused["code"], "elicitation_invalid_request");
    assert_eq!(
        refused["message"],
        "grant.records[0].payload_b64url.decision: a batch must be keep_existing"
    );
}

/// The names on the open card, as the vault reads them.
async fn filed_names(fixture: &Fixture, id: &Value) -> Value {
    let get = json!({"elicitation_id": id});
    let vault = grant_card::filer("claustrum");
    let card = fixture.call(&vault, "consent.get", get).await.unwrap();
    assert_eq!(card["state"], "pending");
    card["grant"]["subject_names"].clone()
}

/// The vault looks its names up for every filing. One that lost the reply repeats
/// it, and by then a bot can have another name, or none was found.
#[tokio::test]
async fn a_repeated_filing_with_other_names_keeps_the_open_card() {
    for (name, other) in [
        (MIGRATION, PROPOSAL),
        (PROPOSAL, SECRETS_SWITCH),
        (SECRETS_SWITCH, MIGRATION),
    ] {
        let filing: Value = serde_json::from_slice(&sample_bytes(name)).unwrap();
        assert!(filing["dedup_key"].is_string(), "{name}");
        repeat_with_other_names(name, filing.clone(), other).await;
        // Without a key, the records say which card it is.
        let mut filing = filing;
        filing.as_object_mut().unwrap().remove("dedup_key");
        repeat_with_other_names(name, filing, other).await;
    }
}

async fn repeat_with_other_names(name: &str, filing: Value, other: &str) {
    let fixture = Fixture::open(Some("0000000000000000000000000000000a")).await;
    fixture.clock.set(FILED_AT_MS);
    let vault = grant_card::filer("claustrum");
    let file = |request: Value| {
        let (fixture, vault) = (&fixture, &vault);
        async move {
            let filed = fixture.call(vault, "consent.request", request).await;
            filed.unwrap()["elicitation_id"].clone()
        }
    };
    let id = file(filing.clone()).await;
    let mut names = filing["grant"]["subject_names"].clone();
    assert_eq!(filed_names(&fixture, &id).await, names, "{name}");

    let renamed = names.as_object().unwrap().keys().next().unwrap().clone();
    let mut repeated = filing.clone();
    repeated["grant"]["subject_names"] = json!({renamed.as_str(): "Another name"});
    assert_eq!(file(repeated).await, id, "{name}");
    names[&renamed] = json!("Another name");
    assert_eq!(filed_names(&fixture, &id).await, names, "{name}");

    let mut repeated = filing.clone();
    let grant = repeated["grant"].as_object_mut().unwrap();
    grant.remove("subject_names");
    assert_eq!(file(repeated).await, id, "{name}");
    assert_eq!(filed_names(&fixture, &id).await, names, "{name}");

    // Other records are another question.
    let other: Value = serde_json::from_slice(&sample_bytes(other)).unwrap();
    let mut changed = filing.clone();
    changed["grant"] = other["grant"].clone();
    assert_ne!(file(changed).await, id, "{name}");
}
