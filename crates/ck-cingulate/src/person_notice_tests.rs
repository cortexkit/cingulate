//! What a phone's notification says about who asks.

use super::operator_app_tests::{file_card, handler, ordinary_request, requester, FixedClock};
use super::*;

const AGENT: &str = "agent-A";

fn sample(text: &str) -> Value {
    serde_json::from_str::<Value>(text).unwrap()["params"].clone()
}

/// The module on a route of its own, which names no agent and no session.
fn own_route(principal: &str) -> Stamp {
    Stamp {
        principal: Some(principal.into()),
        ..Stamp::default()
    }
}

/// Cards that a requester files, with the subject of each notice. Where the
/// requester can file without an agent, the card is one of those.
fn cards(principal: &str) -> Vec<(Stamp, Value, &'static str)> {
    let consent = ordinary_request();
    let own = || own_route(principal);
    let for_agent = || requester(principal.trim_start_matches("reserved:"), AGENT);
    let package = sample(include_str!(
        "../../../test-vectors/consent-package-card-v1/request.json"
    ));
    match principal {
        "reserved:callosum" => {
            let plan = json!({"kind":"config_plan", "expires_in_ms":300_000, "binding":{}, "config_plan":{
                "plan_digest":"example", "base_revision":"42",
                "apply":{"operation":"change", "rollback_to":null, "modules":[], "review":null},
                "changes":[{"module_id":"example", "path":"settings.enabled", "old":false,
                    "new":true, "old_source":"default", "new_source":"user", "apply":"live"}]
            }});
            vec![(own(), plan, "This computer's settings")]
        }
        "reserved:claustrum" => {
            let access = sample(include_str!(
                "../../../test-vectors/vault-access-cards-served-v1/grant-without-computer-filing-request.json"
            ));
            let passkey = sample(include_str!(
                "../../../test-vectors/vault-recovery-passkey-served-v1/recovery-passkey-filing-request.json"
            ));
            vec![
                (own(), access, "Credential Vault"),
                (own(), passkey, "Credential Vault"),
            ]
        }
        "reserved:astrocyte" => vec![(own(), consent, "Spending Tracker")],
        "reserved:engram" => {
            let mut consent = consent;
            consent["require_presence"] = json!(true);
            vec![(own(), consent, "Backup and Restore")]
        }
        "direct" => vec![(own(), consent, "an unverified local process")],
        "reserved:basal" => {
            let mut decision = consent;
            decision["kind"] = json!("flow_decision");
            decision["flow_decision"] = json!({"decision":"example"});
            decision["options"][0]["effect"] = json!("choose");
            vec![
                (own(), decision, "Automations"),
                (own(), package, "Automations"),
            ]
        }
        "reserved:prefrontal" => {
            let mut module_consent = consent;
            module_consent["require_presence"] = json!(true);
            vec![
                (own(), module_consent.clone(), "Agent Coordination"),
                (
                    own_route("reserved:prefrontal-core"),
                    module_consent,
                    "Agent Coordination",
                ),
                (own(), package.clone(), "Agent Coordination"),
                (
                    own_route("reserved:prefrontal-core"),
                    package,
                    "Agent Coordination",
                ),
            ]
        }
        "reserved:aft" => {
            let sandbox = json!({"kind":"sandbox_escape", "sandbox_escape":{
                "call_key":"build", "command":"make", "cwd":"/example", "shell":"/bin/sh",
                "escapes_level":"standard", "background":false, "reason":"Build it",
                "expires_in_ms":600_000
            }});
            let mut quick = for_agent();
            quick.scope.as_mut().unwrap().attributes.agent_id = None;
            quick.carried_agent_id.clear();
            vec![
                (for_agent(), consent, "Test agent"),
                (quick, sandbox, "Quick session"),
            ]
        }
        // These file only for an agent.
        "reserved:cerebellum"
        | "reserved:plexus"
        | "reserved:broca"
        | "reserved:entorhinal"
        | "reserved:colliculus" => vec![(for_agent(), consent, "Test agent")],
        other => panic!("no sample card for the requester {other}"),
    }
}

#[tokio::test]
async fn no_notification_names_a_callers_id() {
    for admission in REQUESTER_ADMISSIONS {
        for (filer, request, expected) in cards(admission.principal) {
            let kind = request["kind"].clone();
            let (handler, _dir) = handler().await;
            file_card(&handler, &filer, request).await;
            let guard = handler.inner.store.lock().await;
            let notices = guard
                .as_ref()
                .unwrap()
                .access_notices(FixedClock.now_ms())
                .unwrap();
            let [notice] = notices.as_slice() else {
                panic!("{} {kind}: {} notices", admission.principal, notices.len());
            };
            let raw = guard
                .as_ref()
                .unwrap()
                .access_notice_body(notice)
                .unwrap()
                .unwrap();
            let body: Value = serde_json::from_str(&raw).unwrap();
            let subject = body["fields"]["subject"].as_str().unwrap();
            assert_eq!(subject, expected, "{} {kind}", admission.principal);
            assert!(!subject.contains("reserved:"));
        }
    }
}
