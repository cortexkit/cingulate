use crate::served_permissions as permissions;

use std::{fs, path::Path, sync::Arc};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ck_cingulate::{
    PermissionsCallError, PermissionsCatalog, PermissionsRuntime, ResolvedAgent, Resolver, Stamp,
};
use cortexkit_fleet_records::Record;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::HandlerOutcome;

use self::permissions::{DurableFixture, Provider, Runtime};
use crate::{
    grant_card,
    grant_card_v2::{self, GROUPS_FEATURE},
    support::Fixture,
    watch_pending::Watch,
};

pub const CORPUS: &str = "bot-grants-served-v1";
const MODULE: &str = "claustrum";
const MIGRATION: &str = "migration-consent-request.json";
const PROPOSAL: &str = "proposal-consent-request.json";
pub const PERMISSIONS: [&str; 4] = [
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

const MACHINE: &str = "deadbeef100000000000000000000000";
const COMPUTER_NAME: &str = "My Computer";
const PROPOSAL_MACHINE: &str = "0000000000000000000000000000000a";
const PROPOSAL_NOW: i64 = 1_794_355_300_123;

struct VaultInventory {
    catalog: Runtime,
    row: Value,
}

#[async_trait]
impl PermissionsRuntime for VaultInventory {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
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

async fn old_reader(
    f: &Fixture,
    operator: &Stamp,
    id: &str,
    revision: &Value,
    signer: &str,
    signature: &[u8],
) -> Value {
    use grant_card::{capture, refused};
    let list = capture(
        f,
        operator,
        "consent.list_pending",
        json!({
            "clientFeatures":[grant_card::FEATURE], "if_revision":revision
        }),
    )
    .await;
    assert_eq!(list["reply"]["result"]["records"], json!([]), "{list}");
    assert_ne!(list["reply"]["result"]["revision"], *revision);
    let groups_only = capture(
        f,
        operator,
        "consent.list_pending",
        json!({
            "clientFeatures":[GROUPS_FEATURE], "if_revision":revision
        }),
    )
    .await;
    assert_eq!(groups_only["reply"]["result"]["records"], json!([]));
    let get = capture(f, operator, "consent.get", grant_card::get(id)).await;
    refused(&get, "elicitation_not_found", "not found");
    let answer = capture(
        f,
        operator,
        "consent.answer",
        grant_card::approval(id, signer, signature),
    )
    .await;
    refused(&answer, "elicitation_grant_card_required", "grant-card");
    assert_eq!(f.stored_record(id).state, cingulate_store::State::Pending);
    json!({"list":list, "groups_feature_only_list":groups_only, "get":get, "answer":answer})
}

async fn vault_case(name: &str, filing_name: &str, row_count: usize) -> Value {
    use grant_card::{capture, FEATURE};
    // Each vault card runs on its own store.
    let f = if filing_name == PROPOSAL {
        let fixture = Fixture::open(Some(PROPOSAL_MACHINE)).await;
        fixture.clock.set(PROPOSAL_NOW);
        fixture
    } else {
        grant_card::fixture().await
    };
    f.pin_store_instance(crate::watch_pending::INSTANCE);
    let requester = grant_card::filer(MODULE);
    let phone = grant_card::phone();
    let paired_desktop = grant_card::paired_desktop();
    let local_desktop = grant_card::desktop();
    let current = json!({"clientFeatures":[FEATURE, GROUPS_FEATURE]});
    let old = json!({"clientFeatures":[FEATURE]});

    let mut phone_watch = Watch::open(&f.handler, &phone, current.clone());
    let mut paired_watch = Watch::open(&f.handler, &paired_desktop, current.clone());
    let mut old_watch = Watch::open(&f.handler, &phone, old.clone());
    let phone_reread = phone_watch.next_value().await;
    assert_eq!(phone_reread, json!({"type":"reread"}), "{name}");
    let paired_reread = paired_watch.next_value().await;
    assert_eq!(paired_reread, phone_reread, "{name}");
    let old_reread = old_watch.next_value().await;
    assert_eq!(old_reread, phone_reread, "{name}");

    let filing = sample(filing_name);
    let decode = |key: &str| {
        URL_SAFE_NO_PAD
            .decode(filing["grant"][key].as_str().unwrap())
            .unwrap()
    };
    let record = Record::decode(&decode("record_b64url")).unwrap();
    let payload: Value = serde_json::from_slice(&decode("payload_b64url")).unwrap();
    assert_eq!(payload["kind"], "grant-payload/v2", "{name}");
    let (signer, public_key, signature) = grant_card_v2::sign(&record, true);

    let file = capture(&f, &requester, "consent.request", filing.clone()).await;
    let id = file["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("filing {name}: {}", file["reply"]))
        .to_owned();
    let phone_changed = phone_watch.next_value().await;
    assert_eq!(phone_changed["type"], "changed", "{name}");
    let paired_changed = paired_watch.next_value().await;
    assert_eq!(paired_changed, phone_changed, "{name}");
    phone_watch.unsubscribe();
    paired_watch.unsubscribe();
    assert!(matches!(
        phone_watch.outcome().await,
        HandlerOutcome::Streamed
    ));
    assert!(matches!(
        paired_watch.outcome().await,
        HandlerOutcome::Streamed
    ));

    let get = capture(
        &f,
        &phone,
        "consent.get",
        json!({"elicitationId":id, "clientFeatures":current["clientFeatures"]}),
    )
    .await;
    let card = &get["reply"]["result"];
    assert_eq!(phone_changed["card"], *card, "{name}");
    assert_eq!(card["default"], "decline", "{name}");
    assert_eq!(card["onExpiry"], "deny", "{name}");
    assert_eq!(paired_changed["card"], *card, "{name}");
    // The served card must render every vault row with its group labels.
    let rendered = &card["grant"]["card"];
    let rows = rendered["rows"].as_array().unwrap();
    assert_eq!(rows.len(), row_count, "{name}");
    assert_eq!(
        rendered["expert"]["rows"].as_array().unwrap().len(),
        row_count,
        "{name}"
    );
    assert_eq!(
        payload["rows"].as_array().unwrap().len(),
        row_count,
        "{name}"
    );
    for row in rows {
        assert_eq!(
            row["groups"],
            json!([
                {"label":"Change","effect":"change"},
                {"label":"Read","effect":"read"},
                {"label":"Send","effect":"send"}
            ]),
            "{name}"
        );
    }

    let list = capture(&f, &phone, "consent.list_pending", current.clone()).await;
    assert_eq!(list["reply"]["result"]["records"], json!([card]), "{name}");
    let revision = &list["reply"]["result"]["revision"];

    let paired_desktop_get = capture(
        &f,
        &paired_desktop,
        "consent.get",
        json!({"elicitationId":id, "clientFeatures":current["clientFeatures"]}),
    )
    .await;
    assert_eq!(paired_desktop_get["reply"]["result"], *card, "{name}");
    let paired_desktop_list =
        capture(&f, &paired_desktop, "consent.list_pending", current.clone()).await;
    assert_eq!(
        paired_desktop_list["reply"]["result"]["records"],
        json!([card]),
        "{name}"
    );
    let local_desktop_get = capture(
        &f,
        &local_desktop,
        "consent.get",
        json!({"elicitationId":id, "clientFeatures":current["clientFeatures"]}),
    )
    .await;
    assert_eq!(local_desktop_get["reply"]["result"], *card, "{name}");

    let old_exchanges = old_reader(&f, &phone, &id, revision, &signer, &signature).await;

    let mut answer_params = grant_card::approval(&id, &signer, &signature);
    answer_params["clientFeatures"] = current["clientFeatures"].clone();
    let approve = capture(&f, &phone, "consent.answer", answer_params).await;
    assert_eq!(approve["reply"]["result"]["ok"], true, "{approve}");
    assert_eq!(
        approve["reply"]["result"]["elicitation"]["answeredChoiceId"], "approve",
        "{name}"
    );
    assert!(approve["reply"]["result"]["elicitation"]
        .get("grant_container_b64url")
        .is_none());

    let requester_get = capture(&f, &requester, "consent.get", json!({"elicitation_id":id})).await;
    assert_eq!(
        requester_get["reply"]["result"]["answered_choice_id"], "approve",
        "{name}"
    );
    let bytes = URL_SAFE_NO_PAD
        .decode(
            requester_get["reply"]["result"]["grant_container_b64url"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    grant_card::assert_container_bytes(&bytes, &filing, &signature);

    // Observing a later v1 card proves the old watch advanced past the v2 card.
    let (legacy_record, legacy_payload) =
        grant_card::corrected_statement("plexus", grant_card::DELIVERY);
    let legacy_filing = grant_card::encode(legacy_record, &legacy_payload);
    let legacy_file = capture(
        &f,
        &grant_card::filer("plexus"),
        "consent.request",
        legacy_filing,
    )
    .await;
    let old_changed = old_watch.next_value().await;
    assert_eq!(old_changed["type"], "changed", "{name}");
    assert_eq!(
        old_changed["card"]["elicitationId"], legacy_file["reply"]["result"]["elicitation_id"],
        "{name}"
    );
    old_watch.unsubscribe();
    assert!(matches!(
        old_watch.outcome().await,
        HandlerOutcome::Streamed
    ));

    json!({
        "case": name,
        "requester": "reserved:claustrum",
        "approver": "paired phone",
        "signer_public_key_sec1_b64url": public_key,
        "file": file,
        "get": get,
        "list": list,
        "watch": {"params": current, "items": [phone_reread, phone_changed]},
        "paired_desktop_list": paired_desktop_list,
        "paired_desktop_get": paired_desktop_get,
        "paired_desktop_watch": {"params": current, "items": [paired_reread, paired_changed]},
        "local_desktop_get": local_desktop_get,
        "old_reader": old_exchanges,
        "old_watch": {"params": old, "items": [old_reread, old_changed], "later_v1_filing": legacy_file},
        "approve": approve,
        "requester_get": requester_get,
    })
}

pub async fn generate_cases() -> Value {
    let proposal = vault_case("proposal", PROPOSAL, 1).await;
    let migration = vault_case("migration", MIGRATION, 37).await;
    json!({"kind": CORPUS, "cases": [proposal, migration]})
}

struct Directory;

#[async_trait]
impl Resolver for Directory {
    async fn resolve(&self, agent: &str) -> Result<Option<ResolvedAgent>, String> {
        let name = match agent {
            "agent_example_a" => "Cedar",
            "agent_example_b" => "Birch",
            // An agent missing from the directory keeps its id on the card.
            _ => return Ok(None),
        };
        Ok(Some(ResolvedAgent {
            name: Some(name.into()),
            retired: false,
        }))
    }
}

/// Cards that the vault files, as every app gets them.
async fn filed_cards(folder: &str, names: &[&str], ending: &str, now_ms: i64) -> Value {
    let mut cases = vec![];
    for name in names {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../ck-cingulate/tests/fixtures")
            .join(folder)
            .join(format!("{name}{ending}"));
        let filing: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let f = Fixture::open_with_resolver(
            Some(PROPOSAL_MACHINE),
            cingulate_store::CHANGE_LOG_ROWS,
            Arc::new(Directory),
        )
        .await;
        f.clock.set(now_ms);
        f.pin_store_instance(crate::watch_pending::INSTANCE);
        let file = grant_card::capture(
            &f,
            &grant_card::filer(MODULE),
            "consent.request",
            filing.clone(),
        )
        .await;
        let id = &file["reply"]["result"]["elicitation_id"];
        assert!(id.is_string(), "{name}: {file}");
        let read = json!({"elicitationId":id,"clientFeatures":[
            grant_card::FEATURE, GROUPS_FEATURE, "grant-card-secrets", "grant-card-batch"
        ]});
        let get = grant_card::capture(&f, &grant_card::phone(), "consent.get", read.clone()).await;
        let card = &get["reply"]["result"];
        assert!(card["grant"].get("subject_names").is_none(), "{name}");
        for operator in [grant_card::paired_desktop(), grant_card::desktop()] {
            let same = grant_card::capture(&f, &operator, "consent.get", read.clone()).await;
            assert_eq!(same["reply"]["result"], *card, "{name}");
        }
        cases.push(json!({"case":name,"file":file,"get":get}));
    }
    json!({"kind":CORPUS,"cases":cases})
}

/// The cards with display names beside the signed records.
async fn named_cards() -> Value {
    let names = ["migration", "proposal", "secrets-switch"];
    let folder = "claustrum-grant-subject-names-v1";
    filed_cards(folder, &names, "-consent-request.json", PROPOSAL_NOW).await
}

/// The cards with the action that sets labels on other people's issues.
async fn issue_label_cards() -> Value {
    let names = ["7-groups-1-repos", "7-groups-42-repos", "1-groups-3-repos"];
    let folder = "claustrum-issue-label-cards-v1";
    // The card with the new group alone is the newest of the three.
    filed_cards(folder, &names, ".json", 1_794_362_500_123).await
}

fn permissions_vector(method: &str, request: Value, reply: Value) -> Value {
    let stamp = permissions::phone();
    json!({"tag":CORPUS,"method":method,"now_ms":permissions::NOW_MS,"request":request,
        "route":{"principal":stamp.principal,"operator_surface":stamp.operator_surface,"sim_surface":stamp.sim_surface},
        "reply":reply})
}

pub async fn permissions_cases() -> Vec<(&'static str, Value)> {
    let mut cases = Vec::new();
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
        let mut joined = row.clone();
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
        let stem = name.strip_suffix(".json").unwrap();
        cases.push((
            match stem {
                "permissions-migrated" => "permissions-migrated",
                "permissions-partly-removed" => "permissions-partly-removed",
                "permissions-second-covering-grant" => "permissions-second-covering-grant",
                "permissions-v1-only" => "permissions-v1-only",
                _ => unreachable!(),
            },
            permissions_vector("permissions.list_all", json!({}), reply),
        ));
    }
    cases
}

async fn served_permissions_files() -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut files = std::collections::BTreeMap::new();
    for (name, case) in permissions_cases().await {
        let canonical = serde_json::to_vec(&case).unwrap();
        files.insert(
            format!("{name}.sha256"),
            format!("{:x}", Sha256::digest(&canonical)).into_bytes(),
        );
        files.insert(format!("{name}.jcs"), canonical);
        files.insert(
            format!("{name}.json"),
            (serde_json::to_string_pretty(&case).unwrap() + "\n").into_bytes(),
        );
    }
    files
}

/// Every file of the folder but its README and its list of checksums.
pub async fn generate() -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut files = served_permissions_files().await;
    for (name, cases) in [
        ("cases.json", generate_cases().await),
        ("named-cards.json", named_cards().await),
        ("issue-label-cards.json", issue_label_cards().await),
    ] {
        let mut bytes = serde_json::to_vec_pretty(&cases).unwrap();
        bytes.push(b'\n');
        files.insert(name.to_owned(), bytes);
    }
    files
}
