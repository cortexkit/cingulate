#[path = "permissions.rs"]
mod permissions;

use std::{fs, path::Path, sync::Arc};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ck_cingulate::{PermissionsCallError, PermissionsRuntime};
use cortexkit_fleet_records::Record;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::consumer::CatalogList;

use self::permissions::{DurableFixture, Provider, Runtime};
use crate::{grant_card, grant_card_v2, support::Fixture};

const MODULE: &str = "claustrum";
const MIGRATION: &str = "migration-consent-request.json";
const PROPOSAL: &str = "proposal-consent-request.json";
const PERMISSIONS: [&str; 4] = [
    "permissions-migrated.json",
    "permissions-partly-removed.json",
    "permissions-second-covering-grant.json",
    "permissions-v1-only.json",
];

fn sample_bytes(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../ck-cingulate/tests/fixtures/claustrum-bot-grants-switch-v1")
        .join(name);
    fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn sample(name: &str) -> Value {
    serde_json::from_slice(&sample_bytes(name)).unwrap_or_else(|error| panic!("{name}: {error}"))
}

#[test]
fn vault_samples_match_producer_checksums() {
    let checksums = [MIGRATION]
        .into_iter()
        .chain(PERMISSIONS)
        .chain([PROPOSAL])
        .map(|name| format!("{:x}  {name}\n", Sha256::digest(sample_bytes(name))))
        .collect::<String>();
    assert_eq!(checksums.as_bytes(), sample_bytes("SHA256SUMS"));
}

#[tokio::test]
async fn vault_migration_consent_replays_through_phone_approval() {
    replay_consent(MIGRATION, grant_card::fixture().await, 37).await;
}

#[tokio::test]
async fn vault_proposal_consent_replays_through_phone_approval() {
    let fixture = Fixture::open(Some("0000000000000000000000000000000a")).await;
    // The proposal was filed at this time, before its signed delivery deadline.
    fixture.clock.set(1_794_355_300_123);
    replay_consent(PROPOSAL, fixture, 1).await;
}

async fn replay_consent(name: &str, fixture: Fixture, row_count: usize) {
    let filing = sample(name);
    let requester = grant_card::filer(MODULE);
    let phone = grant_card::phone();
    let features = json!([grant_card::FEATURE, grant_card_v2::GROUPS_FEATURE]);

    let request = fixture
        .call(&requester, "consent.request", filing.clone())
        .await
        .unwrap_or_else(|error| panic!("{name} consent.request: {error}"));
    let id = request["elicitation_id"].as_str().unwrap();
    let served = fixture
        .call(
            &phone,
            "consent.get",
            json!({"elicitationId":id,"clientFeatures":features}),
        )
        .await
        .unwrap_or_else(|error| panic!("{name} phone consent.get: {error}"));
    assert_eq!(served["default"], "decline", "{name}");
    assert_eq!(served["onExpiry"], "deny", "{name}");

    let decode = |key| {
        URL_SAFE_NO_PAD
            .decode(filing["grant"][key].as_str().unwrap())
            .unwrap()
    };
    let payload: Value = serde_json::from_slice(&decode("payload_b64url")).unwrap();
    assert_rendered(name, &served["grant"]["card"], &payload, row_count);

    let record = Record::decode(&decode("record_b64url")).unwrap();
    let (signer, _, signature) = grant_card_v2::sign(&record, true);
    let mut answer = grant_card::approval(id, &signer, &signature);
    answer["clientFeatures"] = features;
    let approved = fixture
        .call(&phone, "consent.answer", answer)
        .await
        .unwrap_or_else(|error| panic!("{name} consent.answer: {error}"));
    assert_eq!(approved["ok"], true, "{name}: {approved}");
    assert_eq!(
        approved["elicitation"]["answeredChoiceId"], "approve",
        "{name}"
    );
    assert!(approved["elicitation"]
        .get("grant_container_b64url")
        .is_none());

    let read = fixture
        .call(&requester, "consent.get", json!({"elicitation_id":id}))
        .await
        .unwrap_or_else(|error| panic!("{name} requester consent.get: {error}"));
    assert_eq!(read["answered_choice_id"], "approve", "{name}");
    let container = URL_SAFE_NO_PAD
        .decode(read["grant_container_b64url"].as_str().unwrap())
        .unwrap();
    grant_card::assert_container_bytes(&container, &filing, &signature);
}

fn assert_rendered(name: &str, card: &Value, payload: &Value, row_count: usize) {
    assert_eq!(payload["kind"], "grant-payload/v2", "{name}");
    assert_eq!(card["decision"], payload["decision"], "{name}");
    assert_eq!(card["expires_at_ms"], payload["expires_at_ms"], "{name}");
    assert_eq!(card["replaces"], payload["replaces"], "{name}");
    assert_eq!(card["expert"]["issuer"], payload["issuer"], "{name}");
    assert_eq!(card["expert"]["grant_id"], payload["grant_id"], "{name}");
    let computers: Vec<_> = card["computers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|computer| &computer["machine_id"])
        .collect();
    assert_eq!(json!(computers), payload["computers"], "{name}");
    let rows = card["rows"].as_array().unwrap();
    let experts = card["expert"]["rows"].as_array().unwrap();
    let source = payload["rows"].as_array().unwrap();
    assert_eq!(rows.len(), row_count, "{name}");
    assert_eq!(experts.len(), row_count, "{name}");
    assert_eq!(source.len(), row_count, "{name}");
    for (i, ((row, expert), raw)) in rows.iter().zip(experts).zip(source).enumerate() {
        assert_eq!(
            row["holder"]["id"], raw["holder"]["agent_id"],
            "{name} row {i}"
        );
        assert_eq!(row["subject"]["id"], raw["subject"]["id"], "{name} row {i}");
        assert_eq!(
            row["resource"]["key"], raw["resource"]["key"],
            "{name} row {i}"
        );
        assert_eq!(
            row["resource"]["label"], raw["resource"]["label"],
            "{name} row {i}"
        );
        let groups = raw["groups"].as_array().unwrap();
        assert_eq!(groups.len(), 3, "{name} row {i}");
        let visible: Vec<_> = groups
            .iter()
            .map(|group| json!({"label":group["label"],"effect":group["effect"]}))
            .collect();
        let details: Vec<_> = groups
            .iter()
            .map(|group| json!({"id":group["id"],"digest":group["digest"]}))
            .collect();
        assert_eq!(row["groups"], json!(visible), "{name} row {i}");
        assert_eq!(expert["groups"], json!(details), "{name} row {i}");
        assert_eq!(expert["actions"], json!([]), "{name} row {i}");
        for (effect, field) in [("read", "reads"), ("change", "changes"), ("send", "sends")] {
            let labels: Vec<_> = groups
                .iter()
                .filter(|group| group["effect"] == effect)
                .map(|group| &group["label"])
                .collect();
            assert_eq!(row[field], json!(labels), "{name} row {i}: {field}");
        }
    }
}

const MACHINE: &str = "deadbeef100000000000000000000000";
const COMPUTER_NAME: &str = "My Computer";

struct VaultInventory {
    catalog: Runtime,
    row: Value,
}

#[async_trait]
impl PermissionsRuntime for VaultInventory {
    async fn catalog(&self) -> Result<CatalogList, String> {
        self.catalog.catalog().await
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        Ok(match (module, method) {
            (MODULE, "permissions.list") => {
                assert_eq!(params, json!({}));
                json!({"grants":[self.row]})
            }
            ("callosum", "callosum.fleet_record_status") => {
                let fleet = &self.row["fleet"];
                let id = &fleet["grant_id"];
                let digest = &fleet["record_digest"];
                assert_eq!(params, json!({"records":[{"id":id,"digest":digest}]}));
                json!({"records":[{
                    "id":id,"digest":digest,"known":true,
                    "targets":[{"machine_id":MACHINE,"state":"applied","revision":1}]
                }]})
            }
            ("callosum", "callosum.computers_read") => {
                assert_eq!(params, json!({"machine_ids":[MACHINE]}));
                json!({
                    "self":{"machine_id":MACHINE,"fingerprint":MACHINE,"name":COMPUTER_NAME},
                    "computers":[]
                })
            }
            _ => panic!("unexpected provider call {module} {method}"),
        })
    }
}

#[tokio::test]
async fn vault_permissions_rows_join_without_loss() {
    for name in PERMISSIONS {
        let row = sample(name);
        let vault = Arc::new(VaultInventory {
            catalog: Runtime::new(vec![Provider::new(MODULE, json!([]))]),
            row: row.clone(),
        });
        let fixture = DurableFixture::open_with_machine(vault, false, Some(MACHINE)).await;
        let reply = permissions::call(
            &fixture.handler,
            &permissions::phone(),
            "permissions.list_all",
            json!({}),
        )
        .await
        .unwrap_or_else(|error| panic!("{name} permissions.list_all: {error}"));
        assert_eq!(
            reply["fleet_status_read_at_ms"],
            permissions::NOW_MS,
            "{name}: {reply}"
        );

        // The join expands computer IDs; every other field, including the vault's
        // group/action scope labels, must survive unchanged.
        let mut joined = row;
        assert_eq!(joined["fleet"]["computers"], json!([MACHINE]), "{name}");
        joined["fleet"]["computers"] = json!([{
            "machine_id":MACHINE,"name":COMPUTER_NAME,"name_source":"paired",
            "state":"applied","reason":null,"result_at_ms":null,"revision":1,"this_computer":true
        }]);
        assert_eq!(
            reply["modules"],
            json!([{"module":MODULE,"status":"ok","grants":[joined]}]),
            "{name}"
        );
    }
}
