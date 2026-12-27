use crate::served_permissions as permissions;
use crate::support;

use ck_cingulate::{manifest, Stamp};
use permissions::{
    bind, bound, call, catalog_module, confirmed_phone_revoke, handler, holder_row, phone,
    phone_bind, request_revoke, routed_revoke, row, Answer, DurableFixture, Provider,
    RoutedPermissions, Runtime, NOW_MS,
};
use serde_json::{json, Value};
use std::{fs, sync::Arc};
use subc_client_rs::test_support::{ModuleHarness, OperatorAnswer, OperatorRefusal};
use subc_protocol::{
    manifest::{ManagementOperationKind, ProviderRole},
    session::OperatorConfirmKind,
    Principal,
};

async fn holder_snapshot(grants: Value, catalog: Vec<Provider>, params: Value) -> Value {
    let mut providers = vec![Provider::new("claustrum", grants)];
    providers.extend(catalog);
    call(
        &handler(Arc::new(Runtime::new(providers))),
        &phone(),
        "permissions.list_all",
        params,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn permissions_list_all_binds_row_module_to_provider() {
    let reply = holder_snapshot(
        json!([
            {"id":"mismatch","module":"other"},
            {"id":"missing"},
            {"id":"matching","module":"claustrum"}
        ]),
        vec![],
        json!({}),
    )
    .await;
    assert_eq!(
        reply["modules"],
        json!([{"module":"claustrum","status":"ok","grants":[
            {"id":"mismatch","module":"claustrum"},
            {"id":"missing","module":"claustrum"},
            {"id":"matching","module":"claustrum"}
        ]}])
    );
}

#[tokio::test(start_paused = true)]
async fn federated_rows_relay_labels_filtering_and_liveness_failure() {
    let cases: std::collections::BTreeMap<_, _> =
        permissions::served_cases().await.into_iter().collect();
    let rows = cases["federated-holders"]["reply"]["modules"][0]["grants"]
        .as_array()
        .unwrap();
    let expected = [
        "Juniper · Sage",
        "Juniper · worker for Sage",
        "Juniper · worker",
        "Juniper · automation Morning-digest v3",
        "Juniper · any program",
        "Juniper · everything on it",
    ];
    assert_eq!(rows.len(), expected.len());
    for (row, label) in rows.iter().zip(expected) {
        assert_eq!(row["holder"]["kind"], "federated");
        assert_eq!(row["holder"]["label"], label);
        assert!(row.get("agent_id").is_none());
        assert!(row["holder"].get("agent_id").is_none());
        assert_ne!(row["holder"]["claim"]["kind"], "run");
    }
    assert_eq!(
        cases["federated-holders-agent-filtered"]["reply"]["modules"][0]["grants"],
        json!([])
    );
    let unavailable = &cases["federated-provider-liveness-unavailable"]["reply"]["modules"][0];
    assert_eq!(unavailable["status"], "unreachable");
    assert!(unavailable.get("grants").is_none());
    assert_eq!(cases["federated-revoke"]["reply"]["outcome"], "revoked");
    let named = cases["federated-holders-named"]["reply"]["modules"][0]["grants"]
        .as_array()
        .unwrap();
    let expected_named = [
        "Juniper · “Remote Sage” (Sage)",
        "Juniper · worker for “Remote Sage” (Sage)",
        "Juniper · worker",
        "Juniper · automation “Daily digest” (Morning-digest) v3",
        "Juniper · any program",
        "Juniper · everything on it",
    ];
    for (row, label) in named.iter().zip(expected_named) {
        assert_eq!(row["holder"]["label"], label);
    }
    assert_eq!(named[0]["holder"]["claim"]["agent_name"], "Remote Sage");
    assert_eq!(named[1]["holder"]["claim"]["agent_name"], "Remote Sage");
    assert_eq!(named[3]["holder"]["claim"]["flow_name"], "Daily digest");
    assert_ne!(
        cases["federated-holders"]["reply"]["version"],
        cases["federated-holders-named"]["reply"]["version"]
    );
}

#[tokio::test]
async fn permissions_module_holder_gets_catalog_display_name() {
    let grant = holder_row(
        "named",
        json!({"kind":"module","module_id":"indexer","extra":7}),
    );
    let mut expected = grant.clone();
    expected["holder"]["label"] = json!("Web Indexer");
    let reply = holder_snapshot(
        json!([grant]),
        vec![catalog_module("indexer", Some("Web Indexer"))],
        json!({}),
    )
    .await;
    assert_eq!(
        reply["modules"],
        json!([{"module":"claustrum","status":"ok","grants":[expected]}])
    );
}

#[tokio::test]
async fn permissions_module_holder_provider_label_wins() {
    let grants = json!([
        holder_row(
            "label",
            json!({"kind":"module","module_id":"indexer","label":"Provider name"})
        ),
        holder_row(
            "empty-label",
            json!({"kind":"module","module_id":"indexer","label":""})
        ),
        holder_row(
            "null-label",
            json!({"kind":"module","module_id":"indexer","label":null})
        ),
        holder_row(
            "future-label",
            json!({"kind":"module","module_id":"indexer","label":{"future":true}})
        ),
    ]);
    let reply = holder_snapshot(
        grants.clone(),
        vec![catalog_module("indexer", Some("Web Indexer"))],
        json!({}),
    )
    .await;
    assert_eq!(reply["modules"][0]["grants"], grants);
}

#[tokio::test]
async fn permissions_module_holder_without_catalog_name_stays_unlabeled() {
    let grants = json!([
        holder_row("unknown", json!({"kind":"module","module_id":"unknown"})),
        holder_row("unnamed", json!({"kind":"module","module_id":"unnamed"})),
        holder_row("missing-id", json!({"kind":"module"})),
    ]);
    let reply = holder_snapshot(
        grants.clone(),
        vec![catalog_module("unnamed", None)],
        json!({}),
    )
    .await;
    assert_eq!(reply["modules"][0]["grants"], grants);
}

#[tokio::test]
async fn permissions_non_module_holders_stay_untouched() {
    let grants = json!([
        holder_row("enrolled", json!({"kind":"enrolled","name":"kitchen-tablet","module_id":"indexer"})),
        holder_row("enrolled-label", json!({"kind":"enrolled","name":"desk-tablet","label":"Kitchen tablet","module_id":"indexer"})),
        holder_row("agent", json!({"kind":"agent","agent_id":"agent-alf","module_id":"indexer"})),
        holder_row("future", json!({"kind":"future","module_id":"indexer"})),
        {"id":"missing-holder","extra":true,"module":"claustrum"},
        {"id":"null-holder","holder":null,"module":"claustrum"},
        {"id":"scalar-holder","holder":"indexer","module":"claustrum"},
        "future-row",
    ]);
    let reply = holder_snapshot(
        grants.clone(),
        vec![catalog_module("indexer", Some("Web Indexer"))],
        json!({}),
    )
    .await;
    assert_eq!(reply["modules"][0]["grants"], grants);
}

#[tokio::test]
async fn permissions_module_display_name_changes_version() {
    let grants = json!([holder_row(
        "named",
        json!({"kind":"module","module_id":"indexer"})
    )]);
    let before = holder_snapshot(
        grants.clone(),
        vec![catalog_module("indexer", Some("Web Indexer"))],
        json!({}),
    )
    .await;
    let unchanged = holder_snapshot(
        grants.clone(),
        vec![catalog_module("indexer", Some("Web Indexer"))],
        json!({"since_version":before["version"]}),
    )
    .await;
    assert_eq!(
        unchanged,
        json!({"version":before["version"],"unchanged":true})
    );
    let after = holder_snapshot(
        grants,
        vec![catalog_module("indexer", Some("Renamed Indexer"))],
        json!({"since_version":before["version"]}),
    )
    .await;
    assert_ne!(before["version"], after["version"]);
    assert_eq!(
        after["modules"][0]["grants"][0]["holder"]["label"],
        "Renamed Indexer"
    );
}

#[tokio::test]
async fn permissions_guard_discovery_uses_capability_not_module_name() {
    let mut decoy = Provider::new("cerebellum", json!([]));
    decoy.capabilities = vec!["other/v1".into()];
    let runtime = Arc::new(Runtime::new(vec![
        Provider::new(
            "unrelated-name",
            json!([row("unrelated-name", "b", "agent-alf")]),
        ),
        decoy,
        Provider::new("entorhinal", json!([row("entorhinal", "a", "agent-alf")])),
    ]));
    let handler = handler(runtime.clone());
    let reply = call(&handler, &phone(), "permissions.list_all", json!({}))
        .await
        .unwrap();
    assert_eq!(
        reply["modules"],
        json!([
            {"module":"entorhinal","status":"ok","grants":[row("entorhinal", "a", "agent-alf")]},
            {"module":"unrelated-name","status":"ok","grants":[row("unrelated-name", "b", "agent-alf")]},
        ])
    );
    assert_eq!(runtime.calls.lock().unwrap().len(), 2);
    assert!(runtime
        .calls
        .lock()
        .unwrap()
        .iter()
        .all(|(module, _, _)| module != "cerebellum"));
}

#[tokio::test(start_paused = true)]
async fn permissions_guard_timeout_is_a_named_gap() {
    let mut slow = Provider::new("entorhinal", json!([]));
    slow.list = Answer::Hang;
    let runtime = Arc::new(Runtime::new(vec![
        slow,
        Provider::new("cerebellum", json!([row("cerebellum", "one", "agent-alf")])),
    ]));
    let handler = handler(runtime.clone());
    let reply = call(&handler, &phone(), "permissions.list_all", json!({}))
        .await
        .unwrap();
    assert_eq!(
        reply["modules"],
        json!([
            {"module":"cerebellum","status":"ok","grants":[row("cerebellum", "one", "agent-alf")]},
            {"module":"entorhinal","status":"unreachable"},
        ])
    );
    assert_eq!(runtime.calls.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn permissions_not_ready_refused_unsupported_and_unreadable_are_named_gaps() {
    let mut providers = vec![];
    for name in [
        "not-ready",
        "refuses",
        "unsupported",
        "unknown-method",
        "bad-reply",
    ] {
        let mut p = Provider::new(name, json!([]));
        match name {
            "not-ready" => p.ready = false,
            "refuses" => p.list = Answer::Refused("permissions_operator_required"),
            "unsupported" => p.supports_list = false,
            "unknown-method" => p.list = Answer::Refused("unknown_method"),
            "bad-reply" => p.list = Answer::Reply(json!({"not_grants":[]})),
            _ => unreachable!(),
        }
        providers.push(p);
    }
    let runtime = Arc::new(Runtime::new(providers));
    let reply = call(
        &handler(runtime.clone()),
        &phone(),
        "permissions.list_all",
        json!({}),
    )
    .await
    .unwrap();
    assert_eq!(
        reply["modules"],
        json!([
            {"module":"bad-reply","status":"unreachable"},
            {"module":"not-ready","status":"unreachable"},
            {"module":"refuses","status":"unreachable"},
            {"module":"unknown-method","status":"unsupported"},
            {"module":"unsupported","status":"unsupported"},
        ])
    );
    assert_eq!(runtime.calls.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn permissions_revoke_routes_once_to_the_holding_provider_and_preserves_codes() {
    for (answer, expected) in [
        (
            Answer::Reply(json!({"outcome":"revoked","message":"Also turned off reminders."})),
            json!({"outcome":"revoked","message":"Also turned off reminders."}),
        ),
        (
            Answer::Reply(json!({"outcome":"revoked","stopping":true})),
            json!({"outcome":"stopping"}),
        ),
        (
            Answer::Reply(json!({"outcome":"not_found"})),
            json!({"outcome":"already_gone"}),
        ),
        (
            Answer::Reply(json!({"outcome":"not_found","message":"Already gone."})),
            json!({"outcome":"already_gone"}),
        ),
        (
            Answer::Refused("grant_locked"),
            json!({"outcome":"refused","code":"grant_locked"}),
        ),
        (Answer::Lost, json!({"outcome":"module_unreachable"})),
        (
            Answer::Reply(json!({"outcome":"save_unconfirmed","message":"Work may finish."})),
            json!({"outcome":"module_unreachable"}),
        ),
        (
            Answer::Reply(json!({"garbled":true})),
            json!({"outcome":"module_unreachable"}),
        ),
    ] {
        let mut target = Provider::new("unrelated-name", json!([]));
        target.revoke = answer;
        let runtime = Arc::new(Runtime::new(vec![
            Provider::new("cerebellum", json!([])),
            target,
        ]));
        let reply = confirmed_phone_revoke(
            &handler(runtime.clone()),
            json!({"module":"unrelated-name","id":"held-grant"}),
        )
        .await
        .unwrap();
        assert_eq!(reply, expected);
        assert_eq!(
            revoke_calls(&runtime),
            [(
                "unrelated-name".into(),
                "permissions.revoke".into(),
                json!({"id":"held-grant"})
            )]
        );
    }
}

async fn durable_revoke_reply(response: Value) -> Value {
    let mut provider = Provider::new("cerebellum", json!([])).durable();
    provider.revoke = Answer::Reply(response);
    let fixture = DurableFixture::open(Arc::new(Runtime::new(vec![provider])), false).await;
    confirmed_phone_revoke(&fixture.handler, json!({"module":"cerebellum","id":"one"}))
        .await
        .unwrap()
}

#[tokio::test]
async fn durable_save_unconfirmed_preserves_valid_text() {
    for message in ["é".to_owned(), "🪶".repeat(200)] {
        let reply =
            durable_revoke_reply(json!({"outcome":"save_unconfirmed","message":message})).await;
        assert_eq!(reply, json!({"outcome":"pending","message":message}));
    }
    let revoked =
        durable_revoke_reply(json!({"outcome":"revoked","message":"Also removed reminders."}))
            .await;
    assert_eq!(
        revoked,
        json!({"outcome":"revoked","message":"Also removed reminders."})
    );
}

#[tokio::test]
async fn durable_save_unconfirmed_omits_invalid_messages() {
    for (case, message) in [
        ("empty", Some(json!(""))),
        ("201 scalars", Some(json!("é".repeat(201)))),
        ("newline", Some(json!("Two\nlines"))),
        ("control", Some(json!("A\u{007f}B"))),
        ("leading space", Some(json!(" Work may finish."))),
        ("trailing space", Some(json!("Work may finish.\u{00a0}"))),
        ("line separator", Some(json!("A\u{2028}B"))),
        ("paragraph separator", Some(json!("A\u{2029}B"))),
        ("bidi letter mark", Some(json!("A\u{061c}B"))),
        ("bidi direction mark", Some(json!("A\u{200f}B"))),
        ("bidi override", Some(json!("A\u{202e}B"))),
        ("bidi isolate", Some(json!("A\u{2066}B"))),
        ("null", Some(Value::Null)),
        ("number", Some(json!(42))),
        ("missing", None),
    ] {
        let mut response = json!({"outcome":"save_unconfirmed"});
        if let Some(message) = message {
            response["message"] = message;
        }
        assert_eq!(
            durable_revoke_reply(response).await,
            json!({"outcome":"pending"}),
            "{case}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn permissions_revoke_timeout_is_unknown_and_never_retried() {
    let mut p = Provider::new("entorhinal", json!([]));
    p.revoke = Answer::Hang;
    let runtime = Arc::new(Runtime::new(vec![p]));
    let reply = confirmed_phone_revoke(
        &handler(runtime.clone()),
        json!({"module":"entorhinal","id":"one"}),
    )
    .await
    .unwrap();
    assert_eq!(reply, json!({"outcome":"module_unreachable"}));
    assert_eq!(revoke_calls(&runtime).len(), 1);
}

#[tokio::test]
async fn permissions_catalog_failure_refuses_before_any_provider_call() {
    let mut runtime = Runtime::new(vec![Provider::new("entorhinal", json!([]))]);
    runtime.catalog_available = false;
    let runtime = Arc::new(runtime);
    let handler = handler(runtime.clone());
    let expected =
        json!({"code":"permissions_unavailable","message":"permissions catalog is unavailable"});
    assert_eq!(
        call(&handler, &phone(), "permissions.list_all", json!({}))
            .await
            .unwrap_err(),
        expected
    );
    let reply = routed_revoke(
        &handler,
        phone_bind(),
        json!({"module":"entorhinal","id":"one"}),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(reply["code"], expected["code"]);
    assert_eq!(reply["message"], expected["message"]);
    assert!(runtime.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn permissions_non_provider_and_not_ready_revoke_never_send() {
    let mut p = Provider::new("configured", json!([]));
    p.ready = false;
    let mut decoy = Provider::new("cerebellum", json!([]));
    decoy.capabilities.clear();
    let runtime = Arc::new(Runtime::new(vec![p, decoy]));
    let handler = handler(runtime.clone());
    for (module, expected) in [
        ("configured", json!({"outcome":"module_unreachable"})),
        (
            "cerebellum",
            json!({"outcome":"refused","code":"not_a_provider"}),
        ),
        (
            "missing",
            json!({"outcome":"refused","code":"not_a_provider"}),
        ),
    ] {
        assert_eq!(
            routed_revoke(
                &handler,
                phone_bind(),
                json!({"module":module,"id":"one"}),
                None,
            )
            .await
            .unwrap(),
            expected
        );
    }
    assert!(runtime.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn permissions_harness_vectors_admit_sim_lists_but_only_phone_and_app_mutations() {
    let fixture = support::Fixture::open(None).await;
    let runtime = Arc::new(Runtime::new(vec![Provider::new(
        "entorhinal",
        json!([row("entorhinal", "one", "agent-alf")]),
    )]));
    fixture.handler.set_permissions_runtime(runtime.clone());
    for line in include_str!("../../../../test-vectors/device-class-harness/harness.jsonl").lines()
    {
        let vector: Value = serde_json::from_str(line).unwrap();
        for principal in ["callosum", "plexus"] {
            let stamp = bound(principal, vector["harness"].as_str().unwrap());
            let operator = principal == "callosum"
                && matches!(vector["class"].as_str(), Some("phone" | "app"));
            let sim = principal == "callosum" && vector["class"] == "sim";
            assert_eq!(stamp.operator_surface, operator);
            assert_eq!(stamp.sim_surface, sim);
            for (method, params, allowed) in [
                ("permissions.list_all", json!({}), operator || sim),
                (
                    "permissions.revoke",
                    json!({"module":"entorhinal","id":"one"}),
                    operator,
                ),
            ] {
                let result = if method == "permissions.revoke" {
                    let route = bind(
                        Principal::Reserved {
                            module_id: principal.into(),
                        },
                        &stamp.harness,
                    );
                    routed_revoke(
                        &fixture.handler,
                        route,
                        params,
                        operator.then_some(OperatorAnswer::Confirmed),
                    )
                    .await
                } else {
                    call(&fixture.handler, &stamp, method, params).await
                };
                if allowed {
                    let reply = result.unwrap();
                    if method == "permissions.list_all" {
                        assert_eq!(
                            reply["modules"][0]["grants"],
                            json!([row("entorhinal", "one", "agent-alf")])
                        );
                    } else {
                        assert_eq!(reply["outcome"], "revoked");
                    }
                } else {
                    assert_eq!(result.unwrap_err()["code"], "permissions_operator_required");
                }
            }
            for (method, params) in [
                ("consent.list_pending", json!({})),
                (
                    "consent.answer",
                    json!({"elicitationId":"absent","choiceId":"decline"}),
                ),
            ] {
                let result = call(&fixture.handler, &stamp, method, params).await;
                if operator {
                    assert!(result.is_ok());
                } else {
                    assert_eq!(result.unwrap_err()["code"], "elicitation_operator_required");
                }
            }
        }
    }
    // Two lists and two revokes from the operator routes, plus the read of
    // the holder's rows that precedes each revoke's confirmation.
    assert_eq!(runtime.calls.lock().unwrap().len(), 7);
}

#[tokio::test]
async fn permissions_refuses_body_authority_and_requires_a_confirmation_route_for_direct_revoke() {
    let runtime = Arc::new(Runtime::new(vec![Provider::new("entorhinal", json!([]))]));
    let handler = handler(runtime.clone());
    for principal in [
        None,
        Some(Principal::Unverified),
        Some(Principal::Reserved {
            module_id: "entorhinal".into(),
        }),
        Some(Principal::Reserved {
            module_id: "callosum".into(),
        }),
    ] {
        let stamp = Stamp::from_principal(principal.as_ref());
        for method in ["permissions.list_all", "permissions.revoke"] {
            assert_eq!(call(&handler, &stamp, method, json!({"module":"entorhinal","id":"one","operator_surface":true,"sim_surface":true,"principal":"direct"})).await.unwrap_err()["code"], "permissions_operator_required");
        }
    }
    assert!(runtime.calls.lock().unwrap().is_empty());
    let direct = Stamp::from_principal(Some(&Principal::Direct));
    assert_eq!(
        call(
            &handler,
            &direct,
            "permissions.revoke",
            json!({"module":"entorhinal","id":"one"})
        )
        .await
        .unwrap(),
        json!({"outcome":"refused","code":"operator_confirmation_declined"})
    );
    assert!(revoke_calls(&runtime).is_empty());
    assert!(call(&handler, &direct, "permissions.list_all", json!({}))
        .await
        .is_ok());
}

#[tokio::test]
async fn permissions_filters_agents_and_hashes_the_current_snapshot_for_conditional_reads() {
    let runtime = Arc::new(Runtime::new(vec![Provider::new(
        "entorhinal",
        json!([
            row("entorhinal", "a", "agent-alf"),
            row("entorhinal", "b", "other-agent")
        ]),
    )]));
    let handler = handler(runtime.clone());
    let full = call(&handler, &phone(), "permissions.list_all", json!({}))
        .await
        .unwrap();
    let filtered = call(
        &handler,
        &phone(),
        "permissions.list_all",
        json!({"agent_id":"agent-alf"}),
    )
    .await
    .unwrap();
    assert_eq!(
        filtered["modules"][0]["grants"],
        json!([row("entorhinal", "a", "agent-alf")])
    );
    assert_ne!(full["version"], filtered["version"]);
    assert_eq!(
        runtime.calls.lock().unwrap()[1].2,
        json!({"agent_id":"agent-alf"})
    );
    let unchanged = call(
        &handler,
        &phone(),
        "permissions.list_all",
        json!({"agent_id":"agent-alf","since_version":filtered["version"]}),
    )
    .await
    .unwrap();
    assert_eq!(
        unchanged,
        json!({"version":filtered["version"],"unchanged":true})
    );
    let changed = call(
        &handler,
        &phone(),
        "permissions.list_all",
        json!({"since_version":filtered["version"]}),
    )
    .await
    .unwrap();
    assert_eq!(changed, full);
}

#[test]
fn permissions_manifest_has_query_and_mutate_without_claiming_provider_capability() {
    let manifest = manifest();
    assert!(!manifest
        .capabilities
        .unwrap()
        .provides
        .contains(&"permissions/v1".into()));
    let ProviderRole::ManagementSurface { operations, .. } = &manifest.provides[0] else {
        panic!("management role missing")
    };
    for (name, kind) in [
        ("permissions.list_all", ManagementOperationKind::Query),
        ("permissions.revoke", ManagementOperationKind::Mutate),
        (
            "permissions.went_back_seen",
            ManagementOperationKind::Mutate,
        ),
    ] {
        assert_eq!(
            operations.iter().find(|op| op.name == name).unwrap().kind,
            kind
        );
    }
}

#[test]
fn permissions_revoke_is_a_confirmed_operation_not_a_routine_operation() {
    let manifest = manifest();
    assert!(manifest.validate_confirm_operations().is_ok());
    let wire = serde_json::to_value(manifest).unwrap();
    assert!(wire["confirm_operations"]
        .as_array()
        .unwrap()
        .contains(&json!("permissions.revoke")));
    assert!(!wire["routine_operations"]
        .as_array()
        .is_some_and(|ops| ops.contains(&json!("permissions.revoke"))));
}

/// The device check for removing a denial must never be confirmed silently.
/// The daemon skips the prompt only for operations listed in
/// `confirm_operations`, so `permissions.unblock` must stay out of it.
#[test]
fn permissions_unblock_is_never_a_silently_confirmed_operation() {
    let wire = serde_json::to_value(manifest()).unwrap();
    for list in ["confirm_operations", "routine_operations"] {
        assert!(
            !wire[list]
                .as_array()
                .is_some_and(|ops| ops.contains(&json!("permissions.unblock"))),
            "{list}"
        );
    }
    assert!(wire["capabilities"]["provides"]
        .as_array()
        .unwrap()
        .contains(&json!("deny-revoke-check/v1")));
}

#[tokio::test]
async fn permissions_original_aggregator_vectors_match_real_handler_replies() {
    let grants = support::vector("permissions-v1", "provider-list.json")["reply"]["grants"].clone();
    // The handler fixture filters by `agent_id` on the `agent_id` field, so it
    // can replay only the rows a real provider would filter the same way.
    let grants: Value = Value::Array(
        grants
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row.get("agent_id").is_some())
            .cloned()
            .collect(),
    );
    assert!(
        grants.as_array().unwrap().len() < 8,
        "some rows are filtered"
    );
    let mut tested = 0;
    for entry in fs::read_dir(permissions::root()).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_stem().unwrap().to_str().unwrap();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json")
            || name.starts_with("served-")
            || name.starts_with("federated-")
            || name == "list-all-holder-labels"
        {
            continue;
        }
        let vector: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        if vector["method"] != "permissions.list_all" && vector["request"].get("module").is_none() {
            continue;
        }
        let mut cerebellum = Provider::new("cerebellum", grants.clone());
        cerebellum.revoke = match name {
            "revoke-stopping" => Answer::Reply(json!({"outcome":"revoked","stopping":true})),
            "revoke-already-gone" => Answer::Reply(json!({"outcome":"not_found"})),
            _ => Answer::Reply(json!({"outcome":"revoked"})),
        };
        let mut providers = vec![cerebellum];
        if name == "list-all-unreachable" || name == "revoke-module-unreachable" {
            let mut unreachable = Provider::new("plexus", json!([]));
            unreachable.list = Answer::Lost;
            unreachable.revoke = Answer::Lost;
            providers.push(unreachable);
        }
        if name == "list-all-unsupported" {
            let mut unsupported = Provider::new("aft", json!([]));
            unsupported.supports_list = false;
            providers.push(unsupported);
        }
        let stamp = Stamp {
            principal: vector["route"]["principal"].as_str().map(str::to_owned),
            operator_surface: vector["route"]["operator_surface"]
                .as_bool()
                .unwrap_or(false),
            ..Default::default()
        };
        let handler = handler(Arc::new(Runtime::new(providers)));
        let method = vector["method"].as_str().unwrap();
        let params = vector["request"].clone();
        let result = if method == "permissions.revoke"
            && vector.get("reply").is_some()
            && vector["reply"]["code"] != "not_a_provider"
        {
            let route = if stamp.principal.as_deref() == Some("direct") {
                bind(Principal::Direct, "local")
            } else {
                phone_bind()
            };
            routed_revoke(&handler, route, params, Some(OperatorAnswer::Confirmed)).await
        } else {
            call(&handler, &stamp, method, params).await
        };
        if let Some(reply) = vector.get("reply") {
            assert_eq!(&result.unwrap(), reply, "{name}");
        } else {
            assert_eq!(result.unwrap_err(), vector["error"], "{name}");
        }
        tested += 1;
    }
    assert_eq!(tested, 14);
}

#[tokio::test(start_paused = true)]
async fn permissions_served_vectors_regenerate_byte_for_byte() {
    let generated = permissions::served_files().await;
    assert_eq!(generated.len(), 60);
    for (name, bytes) in generated {
        assert_eq!(
            fs::read(permissions::root().join(&name)).unwrap(),
            bytes,
            "served bytes: {name}"
        );
    }
}

/// The provider calls other than `permissions.list`. A revoke reads the
/// holder's rows before it confirms, so tests about what a revoke sent look
/// only at the other calls.
fn revoke_calls(runtime: &Runtime) -> Vec<(String, String, Value)> {
    runtime
        .calls
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, method, _)| method != "permissions.list")
        .cloned()
        .collect()
}

fn grant_provider() -> Provider {
    Provider::new(
        "cerebellum",
        json!([row("cerebellum", "computer-1", "agent-alf")]),
    )
    .durable()
}

async fn revoke_computer_grant(handler: &ck_cingulate::Handler) -> Result<Value, Value> {
    confirmed_phone_revoke(handler, json!({"module":"cerebellum","id":"computer-1"})).await
}

#[tokio::test(start_paused = true)]
async fn permissions_revoke_confirms_once_per_call_before_queueing_or_forwarding() {
    let mut provider = grant_provider();
    provider.display_name = Some("Browser and Computer Use".into());
    let runtime = Arc::new(Runtime::new(vec![provider]));
    let fixture = DurableFixture::open(runtime.clone(), false).await;
    let mut daemon = ModuleHarness::start(
        |_| RoutedPermissions(fixture.handler.clone()),
        [
            OperatorAnswer::Refused {
                refusal: OperatorRefusal::Declined,
                reason: "operator declined".into(),
            },
            OperatorAnswer::NoAnswer,
            OperatorAnswer::Confirmed,
            OperatorAnswer::Confirmed,
        ],
    )
    .await;
    let route = daemon.bind_route(bind(Principal::Direct, "local")).await;
    let params = json!({"module":"cerebellum","id":"computer-1"});
    let count_queued = || {
        fixture
            .sql()
            .query_row("SELECT count(*) FROM grant_revokes", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap()
    };

    let error = request_revoke(&mut daemon, route, json!({"module":"cerebellum"}))
        .await
        .unwrap_err();
    assert_eq!(error["code"], "elicitation_invalid_request");
    assert_eq!(daemon.confirm_requests().count(), 0);
    for attempt in 1..=2 {
        let reply = request_revoke(&mut daemon, route, params.clone())
            .await
            .unwrap();
        assert_eq!(
            reply,
            json!({"outcome":"refused","code":"operator_confirmation_declined"})
        );
        assert_eq!(daemon.confirm_requests().count(), attempt);
        assert_eq!(count_queued(), 0);
        assert!(fixture.publisher.calls.lock().unwrap().is_empty());
        assert!(revoke_calls(&runtime).is_empty());
    }
    for attempt in 1..=2 {
        let reply = request_revoke(&mut daemon, route, params.clone())
            .await
            .unwrap();
        assert_eq!(reply, json!({"outcome":"revoked"}));
        assert_eq!(daemon.confirm_requests().count(), attempt + 2);
        assert_eq!(count_queued(), 1);
        assert_eq!(revoke_calls(&runtime).len(), attempt);
    }
    daemon.shutdown().await;
    assert_eq!(daemon.confirm_requests().count(), 4);
    for (_, request) in daemon.confirm_requests() {
        assert_eq!(request.route_channel, 7);
        assert_eq!(request.route_epoch, 11);
        assert_eq!(
            request.summary,
            "Revoke this permission in Browser and Computer Use"
        );
        assert_eq!(request.kind, Some(OperatorConfirmKind::Operation));
        assert_eq!(request.operation.as_deref(), Some("permissions.revoke"));
    }
}

#[tokio::test]
async fn declared_provider_returns_direct_result_and_annotates_pending_inventory() {
    let runtime = Arc::new(Runtime::new(vec![grant_provider()]));
    let fixture = DurableFixture::open(runtime.clone(), false).await;
    let before = call(
        &fixture.handler,
        &phone(),
        "permissions.list_all",
        json!({}),
    )
    .await
    .unwrap();
    // A filtered read that omits the row does not discard its observed timestamp.
    call(
        &fixture.handler,
        &phone(),
        "permissions.list_all",
        json!({"agent_id":"another-agent"}),
    )
    .await
    .unwrap();
    assert_eq!(
        revoke_computer_grant(&fixture.handler).await.unwrap(),
        json!({"outcome":"revoked"})
    );
    assert_eq!(
        revoke_computer_grant(&fixture.handler).await.unwrap(),
        json!({"outcome":"revoked"})
    );
    let after = call(
        &fixture.handler,
        &phone(),
        "permissions.list_all",
        json!({"since_version":before["version"]}),
    )
    .await
    .unwrap();
    assert_ne!(before["version"], after["version"]);
    assert_eq!(
        after["modules"][0]["grants"][0]["revoke_pending"],
        json!({"requested_at_ms":NOW_MS})
    );

    let sent = fixture.publisher.calls.lock().unwrap();
    assert_eq!(
        sent.len(),
        1,
        "a repeated revoke reused the published pending row"
    );
    assert_eq!(sent[0].granted_at_ms, Some(1_000_000));
    assert_eq!(sent[0].requested_at_ms, NOW_MS);
    assert_eq!(fixture.sql().query_row(
        "SELECT last_published_at_ms FROM grant_revokes WHERE revoke_id=?1 AND confirmed_at_ms IS NULL",
        [&sent[0].revoke_id], |r| r.get::<_, i64>(0),
    ).unwrap(), NOW_MS);
    assert_eq!(
        runtime
            .calls
            .lock()
            .unwrap()
            .iter()
            .map(|(_, method, _)| method.as_str())
            .collect::<Vec<_>>(),
        // Each revoke first reads the holder's rows to choose its confirmation.
        [
            "permissions.list",
            "permissions.list",
            "permissions.list",
            "permissions.revoke",
            "permissions.list",
            "permissions.revoke",
            "permissions.list"
        ]
    );
}

#[tokio::test]
async fn renewed_revoke_replaces_a_confirmation_that_does_not_cover_the_newest_request() {
    for (outcome, regranted_as_deny, applied_at_ms) in [
        ("revoked", false, NOW_MS + 50),
        ("check_required", true, NOW_MS + 200),
    ] {
        let t1 = NOW_MS;
        let t2 = NOW_MS + 100;
        let t3 = NOW_MS + 200;
        let original = row("cerebellum", "computer-1", "agent-alf");
        let runtime = Arc::new(Runtime::new(vec![Provider::new(
            "cerebellum",
            json!([original.clone()]),
        )
        .durable()]));
        let fixture = DurableFixture::open(runtime, false).await;

        // T1: the holder applies the first revoke, but its bus confirmation has
        // not reached Approvals yet.
        fixture.set_now(t1);
        assert_eq!(
            revoke_computer_grant(&fixture.handler).await.unwrap(),
            json!({"outcome":"revoked"})
        );
        let first = fixture.publisher.calls.lock().unwrap()[0].clone();
        assert_eq!(first.requested_at_ms, t1);
        assert_eq!(first.check, None);

        // T2: the holder grants the same row id again.
        let mut regranted = original;
        regranted["granted_at_ms"] = json!(t2);
        if regranted_as_deny {
            regranted["effect"] = json!("deny");
        }
        fixture.set_now(t2);
        fixture
            .handler
            .set_permissions_runtime(Arc::new(Runtime::new(vec![Provider::new(
                "cerebellum",
                json!([regranted.clone()]),
            )
            .durable()])));
        let inventory = call(
            &fixture.handler,
            &phone(),
            "permissions.list_all",
            json!({}),
        )
        .await
        .unwrap();
        let given_again = &inventory["modules"][0]["grants"][0];
        assert_eq!(given_again["id"], "computer-1");
        assert!(
            given_again.get("revoke_pending").is_none(),
            "the holder will keep what was given after the removal"
        );

        // T3: the direct reply is lost, so the new request reuses the pending
        // revoke. A denial also adds its newly passed device check, which is
        // the one reuse case that republishes the original event.
        let mut holder = Provider::new("cerebellum", json!([regranted])).durable();
        holder.revoke = Answer::Lost;
        fixture
            .handler
            .set_permissions_runtime(Arc::new(Runtime::new(vec![holder])));
        fixture.set_now(t3);
        assert_eq!(
            revoke_computer_grant(&fixture.handler).await.unwrap(),
            json!({"outcome":"pending"})
        );
        let reused = fixture.publisher.calls.lock().unwrap().clone();
        assert_eq!(reused.len(), if regranted_as_deny { 2 } else { 1 });
        assert!(reused
            .iter()
            .all(|event| event.revoke_id == first.revoke_id));
        assert!(reused.iter().all(|event| event.requested_at_ms == t1));

        // The old confirmation must not clear the T3 removal. Its replacement
        // is published before the confirmation ingestion returns.
        let confirmation = json!({"revoke_id":first.revoke_id,"grant_id":"computer-1",
            "outcome":outcome,"applied_at_ms":applied_at_ms});
        fixture
            .handler
            .ingest_grant_revoke_confirmation(
                "cerebellum",
                &serde_json::to_vec(&confirmation).unwrap(),
            )
            .await
            .unwrap();
        let published = fixture.publisher.calls.lock().unwrap().clone();
        let replacement = published.last().unwrap();
        assert_ne!(replacement.revoke_id, first.revoke_id);
        assert_eq!(replacement.requested_at_ms, t3);
        assert_eq!(replacement.granted_at_ms, None);
        assert_eq!(
            replacement.check,
            regranted_as_deny.then_some(cingulate_store::RevokeCheck::Device)
        );
        let pending = call(
            &fixture.handler,
            &phone(),
            "permissions.list_all",
            json!({}),
        )
        .await
        .unwrap();
        assert_eq!(
            pending["modules"][0]["grants"][0]["revoke_pending"],
            json!({"requested_at_ms":t3})
        );

        let confirmation = json!({"revoke_id":replacement.revoke_id,"grant_id":"computer-1",
            "outcome":"revoked","applied_at_ms":t3});
        fixture
            .handler
            .ingest_grant_revoke_confirmation(
                "cerebellum",
                &serde_json::to_vec(&confirmation).unwrap(),
            )
            .await
            .unwrap();
        let after = call(
            &fixture.handler,
            &phone(),
            "permissions.list_all",
            json!({}),
        )
        .await
        .unwrap();
        assert!(after["modules"][0]["grants"][0]
            .get("revoke_pending")
            .is_none());
        assert_eq!(
            fixture
                .sql()
                .query_row(
                    "SELECT COUNT(*) FROM grant_revokes WHERE confirmed_at_ms IS NULL",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap(),
            0
        );
    }
}

#[tokio::test]
async fn down_declared_provider_queues_even_without_a_known_grant_row() {
    let mut provider = grant_provider();
    provider.ready = false;
    provider.revoke = Answer::Lost;
    let runtime = Arc::new(Runtime::new(vec![provider]));
    let fixture = DurableFixture::open(runtime.clone(), false).await;
    assert_eq!(
        revoke_computer_grant(&fixture.handler).await.unwrap(),
        json!({"outcome":"pending"})
    );
    assert!(runtime.calls.lock().unwrap().is_empty());
    let sent = fixture.publisher.calls.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].granted_at_ms, None);
    assert!(serde_json::to_value(&sent[0])
        .unwrap()
        .get("granted_at_ms")
        .is_none());
}

#[tokio::test]
async fn undeclared_provider_still_revokes_directly_without_using_the_outbox() {
    let mut provider = grant_provider();
    provider.capabilities.pop();
    let runtime = Arc::new(Runtime::new(vec![provider]));
    let fixture = DurableFixture::open(runtime.clone(), true).await;
    assert_eq!(
        revoke_computer_grant(&fixture.handler).await.unwrap(),
        json!({"outcome":"revoked"})
    );
    assert_eq!(
        revoke_calls(&runtime),
        [(
            "cerebellum".into(),
            "permissions.revoke".into(),
            json!({"id":"computer-1"})
        )]
    );
    assert!(fixture.publisher.calls.lock().unwrap().is_empty());
    assert_eq!(
        fixture
            .sql()
            .query_row("SELECT count(*) FROM grant_revokes", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn failed_publish_retains_the_unpublished_row_and_still_calls_the_provider() {
    let runtime = Arc::new(Runtime::new(vec![grant_provider()]));
    let fixture = DurableFixture::open(runtime.clone(), true).await;
    assert_eq!(
        revoke_computer_grant(&fixture.handler).await.unwrap(),
        json!({"outcome":"revoked"})
    );
    assert_eq!(revoke_calls(&runtime).len(), 1);
    let sent = fixture.publisher.calls.lock().unwrap();
    assert_eq!(sent.len(), 1);
    let status = fixture.sql().query_row("SELECT last_published_at_ms FROM grant_revokes WHERE revoke_id=?1 AND confirmed_at_ms IS NULL",
        [&sent[0].revoke_id], |r| r.get::<_, Option<i64>>(0)).unwrap();
    assert_eq!(status, None);
}

#[tokio::test]
async fn failed_outbox_insert_refuses_without_publish_or_direct_call() {
    let runtime = Arc::new(Runtime::new(vec![grant_provider()]));
    let fixture = DurableFixture::open(runtime.clone(), false).await;
    fixture.sql().execute_batch("CREATE TRIGGER reject_insert BEFORE INSERT ON grant_revokes BEGIN SELECT RAISE(ABORT, 'injected'); END").unwrap();
    assert_eq!(
        revoke_computer_grant(&fixture.handler).await.unwrap_err()["code"],
        "permissions_unavailable"
    );
    assert!(fixture.publisher.calls.lock().unwrap().is_empty());
    assert!(revoke_calls(&runtime).is_empty());
}
