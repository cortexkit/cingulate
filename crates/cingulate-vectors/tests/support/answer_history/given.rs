use std::sync::atomic::AtomicU8;

use cingulate_grant::{
    DenyAction, DenyComputers, DenyHolder, DenyInput, DenyPayload, DenyRowInput, DenySubject,
};
use cortexkit_fleet_records::{encode_container, fingerprint, signing_input, Deny, Signer};
use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};

use super::*;

const FLEET: &str = "12121212121212121212121212121212";
const MAIL: &str = "mail-1";

fn signed(record: &Record, payload: Option<&[u8]>) -> String {
    let key = SigningKey::from_slice(&[7; 32]).unwrap();
    let signer = Signer::Device {
        fingerprint: fingerprint(key.verifying_key().to_encoded_point(false).as_bytes()),
    };
    let signature: Signature = key.sign(&signing_input(record, &signer));
    URL_SAFE_NO_PAD
        .encode(encode_container(record, &signer, signature.to_der().as_bytes(), payload).unwrap())
}

fn permission(id: u8, agent: &str, kind: SubjectKind, subject: &str) -> String {
    let payload = GrantPayload::encode(
        GrantInput {
            grant_id: format!("{id:02x}").repeat(16),
            issuer: "plexus".into(),
            decision: Decision::Use,
            rows: vec![RowInput {
                holder: Holder::Agent {
                    agent_id: agent.into(),
                    workers: None,
                },
                subject: Subject {
                    kind,
                    id: subject.into(),
                    destination: None,
                },
                resource: None,
                actions: vec![Action {
                    id: "read".into(),
                    effect: Effect::Read,
                    label: "Read".into(),
                    definition_digest: "34".repeat(32),
                }],
                groups: vec![],
                methods: None,
            }],
            computers: vec![STUDIO.into()],
            expires_at_ms: None,
            replaces: vec![],
        },
        DAY_1,
    )
    .unwrap();
    let record = Record::Grant(Grant {
        id: payload.grant_id().into(),
        fleet_id: FLEET.into(),
        issuer: "plexus".into(),
        computers: Computers::Listed(payload.computers().to_vec()),
        payload_digest: payload.payload_digest(),
        issued_at_ms: DAY_1 as u64,
        deliver_until_ms: (DAY_1 + DAY) as u64,
    });
    signed(&record, Some(payload.canonical_bytes()))
}

fn denial(id: u8, action: &str, subject: &str, named: bool) -> (Value, Value) {
    let every = id == 4;
    let id = format!("{id:02x}").repeat(16);
    let agent = "agent-cedar";
    let payload = DenyPayload::encode(DenyInput {
        deny_id: id.clone(),
        issuer: "plexus".into(),
        computers: DenyComputers::Fleet,
        rows: vec![DenyRowInput {
            holder: if every {
                DenyHolder::EveryAgent
            } else {
                DenyHolder::Agent {
                    agent_id: agent.into(),
                }
            },
            subject: DenySubject {
                kind: SubjectKind::Connection,
                id: subject.into(),
            },
            actions: Some(vec![DenyAction {
                id: "mail.read".into(),
                label: action.into(),
            }]),
            resource: None,
        }],
    })
    .unwrap();
    let record = Record::Deny(Deny {
        id: id.clone(),
        fleet_id: FLEET.into(),
        issuer: "plexus".into(),
        computers: Computers::Fleet,
        payload_digest: payload.payload_digest(),
        issued_at_ms: (DAY_1 - 1000) as u64,
    });
    let holder = if every {
        json!({"kind":"every_agent"})
    } else {
        json!({"kind":"agent","agent_id":agent})
    };
    let row = json!({"id":id,"module":"plexus","effect":"deny",
        "holder":holder,"subject_label":"Mail","scope":"connection",
        "scope_label":action,"granted_at_ms":DAY_1 - 1000,
        "fleet":{"deny_id":id,"record_digest":record.canonical_digest().unwrap(),
            "row_key":payload.rows()[0].row_key(),"computers":DenyComputers::Fleet}});
    let mut reply = json!({"container_b64url":signed(&record, Some(payload.canonical_bytes()))});
    if named {
        reply["subject_names"] = json!({subject:"Gmail"});
    }
    (row, reply)
}

struct Denials {
    modules: Arc<Modules>,
    records: Vec<(Value, Value)>,
}

#[async_trait]
impl PermissionsRuntime for Denials {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        self.modules.catalog().await
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        match (module, method) {
            ("plexus", "permissions.list") => {
                Ok(json!({"grants":self.records.iter().map(|(row, _)| row).collect::<Vec<_>>()}))
            }
            ("plexus", "permissions.record") => self
                .records
                .iter()
                .find(|(row, _)| row["id"] == params["id"])
                .map(|(_, record)| record.clone())
                .ok_or_else(|| PermissionsCallError::Refused("not_found".into())),
            _ => self.modules.call(module, method, params).await,
        }
    }
}

async fn lift(scene: &Scene, denials: &Denials, which: &[usize]) -> String {
    let targets: Vec<_> = which
        .iter()
        .map(|index| {
            let row = &denials.records[*index].0;
            json!({"module":"plexus","id":row["id"],"record_digest":row["fleet"]["record_digest"]})
        })
        .collect();
    let prepared = scene
        .f
        .ok(
            &route("phone"),
            "permissions.prepare",
            json!({
                "action":"lift","targets":targets,"clientFeatures":["permissions-sign"]
            }),
        )
        .await;
    assert_eq!(prepared["publish_accepts"], json!(["subject_names"]));
    let records = prepared["records"].as_array().unwrap();
    assert_eq!(records.len(), 1);
    let bytes = URL_SAFE_NO_PAD
        .decode(records[0]["record_b64url"].as_str().unwrap())
        .unwrap();
    signed(&Record::decode(&bytes).unwrap(), None)
}

pub(super) async fn case() -> Value {
    let mut scene = Scene::start().await;
    let ids = AtomicU8::new(0xef);
    scene
        .f
        .handler
        .set_preview_challenge_source(Arc::new(move || [ids.fetch_add(1, Ordering::SeqCst); 32]));
    let denials = Arc::new(Denials {
        modules: scene.modules.clone(),
        records: vec![
            denial(1, "Read messages", MAIL, true),
            denial(2, "Read contacts", MAIL, true),
            denial(3, "Read drafts", MAIL, true),
            denial(4, "Read messages", "mail-2", false),
        ],
    });
    scene.f.handler.set_permissions_runtime(denials.clone());

    let publish = "fleet.record_publish";
    let named = permission(5, "agent-cedar", SubjectKind::Connection, MAIL);
    scene
        .call(
            "a plugin switch",
            "computer",
            publish,
            json!({"containers_b64url":[named],"subject_names":{MAIL:"Gmail"}}),
        )
        .await;
    scene.f.clock.set(DAY_1 + 1000);
    let planner = permission(
        6,
        "agent-cedar",
        SubjectKind::Package,
        "@example/garden-planner",
    );
    let notes = permission(
        7,
        "agent-marble",
        SubjectKind::Package,
        "@example/garden-notes",
    );
    scene.call("installing from the Catalog", "catalog", publish, json!({"containers_b64url":[planner,notes],
        "subject_names":{"@example/garden-planner":"Garden Planner","@example/garden-notes":"Garden Notes"}})).await;
    scene.f.clock.set(DAY_1 + 2000);
    let unnamed = permission(8, "agent-marble", SubjectKind::Connection, MAIL);
    scene
        .call(
            "without names",
            "phone",
            publish,
            json!({"containers_b64url":[unnamed]}),
        )
        .await;
    scene.f.clock.set(DAY_1 + 3000);
    let one = lift(&scene, &denials, &[0]).await;
    scene
        .call(
            "taking back one denial",
            "phone",
            publish,
            json!({"containers_b64url":[one]}),
        )
        .await;
    scene.f.clock.set(DAY_1 + 4000);
    let two = lift(&scene, &denials, &[1, 2]).await;
    scene
        .call(
            "taking back two denials",
            "phone",
            publish,
            json!({"containers_b64url":[two]}),
        )
        .await;
    scene.f.clock.set(DAY_1 + 5000);
    let mixed = lift(&scene, &denials, &[3]).await;
    let grant = permission(9, "agent-marble", SubjectKind::Connection, MAIL);
    scene
        .call(
            "a permission and a lift",
            "phone",
            publish,
            json!({"containers_b64url":[grant,mixed],
        "subject_names":{MAIL:"Gmail","mail-2":"Garden Mail"}}),
        )
        .await;
    let page = scene
        .read(
            "the permissions given and denials lifted",
            "phone",
            json!({}),
        )
        .await;
    let entries = page["result"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 7);
    assert_eq!(entries[0]["kind"], "denial_lifted");
    assert_eq!(entries[1]["kind"], "permission_given");
    assert_eq!(entries[5]["answeredBy"], json!({"kind":"person"}));
    assert_eq!(
        entries[0]["summary"],
        "Took back a \"Don't allow\" on all computers · Every Fonso · Garden Mail"
    );
    assert_eq!(
        entries[2]["summary"],
        "Took back 2 \"Don't allow\" rules on all computers · Cedar · Gmail"
    );
    let one_lift = entries
        .iter()
        .find(|entry| entry["answeredAtMs"] == DAY_1 + 3000)
        .unwrap();
    let lifted = scene.f.history_entry(one_lift["id"].as_str().unwrap());
    assert_eq!(
        lifted["said"],
        json!({
            "summary": {"c": "history_denials_lifted", "v": {"count": 1, "complete":true,
                "holder":{"c":"holder_fonso","v":{"fonso":{"id":"agent-cedar"}}},
                "subject":{"kind":"connection","id":"mail-1","name":"Gmail"}}},
            "details": [{"l": {"c": "no_longer_counts"}, "p": [{"c": "denial", "v": {
                "holder": {"c": "holder_fonso", "v": {"fonso": {"id": "agent-cedar"}}},
                "kind": "connection", "subject": {"id": "mail-1", "name": "Gmail"},
                "what": [{"id": "mail.read", "name": "Read messages"}],
            }}], "filed":{"module":"cingulate-grant","code":"may_not_do","values":{
                "holder":"fonso","fonso":{"id":"agent-cedar"},"subject":"Gmail","what":"read messages"}}}],
        })
    );
    scene.finish("given")
}
