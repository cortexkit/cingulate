//! A permission that the person removes has an entry in the history of answers.
use crate::served_permissions as permissions;

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ck_cingulate::{
    GrantRevokePublisher, PermissionsCallError, PermissionsCatalog, PermissionsRuntime,
};
use permissions::{bind, bound, routed_revoke, row, Answer, DurableFixture, Provider, Runtime};
use serde_json::{json, Value};
use subc_client_rs::{
    test_support::{OperatorAnswer, OperatorRefusal},
    RouteBindRequest,
};
use subc_protocol::{peer::RouteBindPeer, Principal};

const PHONE: &str = "0123456789abcdef0123456789abcdef";
const KEY: &str = "computer|connection:example|*";

fn phone() -> RouteBindRequest {
    let callosum = Principal::Reserved {
        module_id: "callosum".into(),
    };
    bind(callosum, &format!("fed-phone:{PHONE}"))
        .with_peer(RouteBindPeer::new().with_peer_build(Some("production".into())))
}

fn mail(id: &str) -> Value {
    json!({"id":id,"agent_id":"agent-cedar","holder":{"kind":"agent","agent_id":"agent-cedar"},
        "subject_label":"Send email","scope":"connection",
        "scope_label":"Send email from this account","granted_at_ms":1_000_000})
}

fn denial() -> Value {
    json!({"id":"deny","effect":"deny","holder":{"kind":"federated","label":"Laptop · Marble"},
        "subject_label":"Send email","scope":"connection",
        "scope_label":"Sending email to example.test","granted_at_ms":1_000_000})
}

fn shared(id: &str) -> Value {
    let mut row = mail(id);
    row["fleet"] = json!({"grant_id":"a".repeat(32),"record_digest":"b".repeat(64),
        "row_key":KEY,"computers":["1".repeat(32),"2".repeat(32)]});
    row
}

fn mail_module(rows: Value) -> Provider {
    let mut provider = Provider::new("plexus", rows).durable();
    provider.display_name = Some("Service Connections".into());
    provider
}

async fn open(provider: Provider) -> DurableFixture {
    DurableFixture::open(Arc::new(Runtime::new(vec![provider])), false).await
}

async fn revoke(f: &DurableFixture, params: Value) -> Value {
    let yes = Some(OperatorAnswer::Confirmed);
    routed_revoke(&f.handler, phone(), params, yes)
        .await
        .unwrap()
}

async fn entries(f: &DurableFixture) -> Vec<Value> {
    let reader = bound("callosum", &format!("fed-phone:{PHONE}"));
    let reply = permissions::call(&f.handler, &reader, "consent.history", json!({}))
        .await
        .unwrap();
    reply["entries"].as_array().unwrap().clone()
}

#[tokio::test]
async fn a_removed_permission_has_one_entry() {
    let f = open(mail_module(json!([mail("mail"), denial()]))).await;
    revoke(&f, json!({"module":"plexus","id":"mail"})).await;
    f.set_now(permissions::NOW_MS + 1);
    let targets = json!([{"module":"plexus","id":"deny"}]);
    revoke(&f, json!({"scope":"this_computer","targets":targets})).await;
    let mut all = entries(&f).await;
    assert_eq!(all.len(), 2);
    for entry in &mut all {
        let id = entry.as_object_mut().unwrap().remove("id").unwrap();
        assert!(id.as_str().unwrap().starts_with("rm_"));
    }
    // A permission is revoked, a "Don't allow" removed.
    let choice =
        |done: &str| json!({"id":"this_computer","label":done,"effect":"remove","answer":done});
    let details = |permission: &str, done: &str| {
        json!([{"label":"About","value":"Send email"},{"label":"Permission","value":permission},
            {"label":"Kept by","value":"Service Connections"},
            {"label":format!("{done} on"),"value":"This computer"}])
    };
    assert_eq!(
        all[1],
        json!({"answeredAtMs":permissions::NOW_MS,"kind":"permission_removed",
            "summary":"Revoked · Send email from this account",
            "subject":{"agentId":"agent-cedar","headAgentId":"agent-cedar","label":"agent-cedar"},
            "details":details("Send email from this account", "Revoked"),
            "choice":choice("Revoked"),"was":"allow",
            "answeredBy":{"kind":"person","device":PHONE}})
    );
    // Removing a "Don't allow" asks for "Verify it's you".
    assert_eq!(
        all[0],
        json!({"answeredAtMs":permissions::NOW_MS + 1,"kind":"permission_removed",
            "summary":"Removed a \"Don't allow\" · Send email · Sending email to example.test",
            "subject":{"label":"Laptop · Marble"},
            "details":details("Sending email to example.test", "Removed"),
            "choice":choice("Removed"),"was":"deny",
            "answeredBy":{"kind":"person","device":PHONE,"verified":true}})
    );
    let reader = bound("callosum", &format!("fed-phone:{PHONE}"));
    for (filter, count) in [
        (json!({"answered_by":"person"}), 2),
        (json!({"answered_by":"fonso"}), 0),
        (json!({"agent_id":"agent-cedar"}), 1),
    ] {
        let page = permissions::call(&f.handler, &reader, "consent.history", filter);
        assert_eq!(
            page.await.unwrap()["entries"].as_array().unwrap().len(),
            count
        );
    }
}

#[tokio::test]
async fn an_unreadable_removal_elsewhere_does_not_duplicate_a_history_entry() {
    let f = open(mail_module(json!([mail("one"), mail("two")]))).await;
    let target = json!({"module":"plexus","id":"one"});
    revoke(&f, target.clone()).await;
    revoke(&f, json!({"module":"plexus","id":"two"})).await;
    assert_eq!(
        f.sql()
            .execute(
                "UPDATE grant_revokes SET fleet='unreadable' WHERE grant_id='two'",
                []
            )
            .unwrap(),
        1
    );
    revoke(&f, target).await;
    assert_eq!(entries(&f).await.len(), 2);
}

#[tokio::test]
async fn a_removal_of_several_permissions_looks_up_the_device_name_once() {
    struct CountNames(Runtime, Mutex<usize>);
    #[async_trait]
    impl PermissionsRuntime for CountNames {
        async fn catalog(&self) -> Result<PermissionsCatalog, String> {
            self.0.catalog().await
        }
        async fn call(
            &self,
            module: &str,
            method: &str,
            params: Value,
        ) -> Result<Value, PermissionsCallError> {
            if method == "callosum.device_names" {
                *self.1.lock().unwrap() += 1;
            }
            self.0.call(module, method, params).await
        }
    }
    let provider = mail_module(json!([mail("a"), mail("b"), mail("c")]));
    let runtime = Arc::new(CountNames(Runtime::new(vec![provider]), Mutex::new(0)));
    let f = DurableFixture::open(runtime.clone(), false).await;
    let targets = ["a", "b", "c"].map(|id| json!({"module":"plexus","id":id}));
    let reply = revoke(&f, json!({"scope":"this_computer","targets":targets})).await;
    assert_eq!(reply["results"].as_array().unwrap().len(), 3);
    tokio::task::yield_now().await;
    assert_eq!(*runtime.1.lock().unwrap(), 1);
}

/// The sentence of such a row means the thing that stands beside it on the page.
#[tokio::test]
async fn a_removal_names_what_the_permission_was_about_and_the_service_that_had_it() {
    let group = json!({"id":"cg_keys","holder":{"kind":"module","module_id":"striatum"},
        "subject_label":"Speech and media keys","scope":"list",
        "scope_label":"can see the accounts and plans of 2 credentials in this group",
        "words":{"subject_label":{"code":"group_media"},
            "scope_label":{"code":"group_list","values":{"count":2}}},
        "granted_at_ms":1_000_000});
    let mut vault = Provider::new("claustrum", json!([group])).durable();
    vault.display_name = Some("Credential Vault".into());
    let routing = permissions::catalog_module("striatum", Some("AI Model Routing"));
    let runtime = Arc::new(Runtime::new(vec![vault, routing]));
    let f = DurableFixture::open(runtime, false).await;
    revoke(&f, json!({"module":"claustrum","id":"cg_keys"})).await;
    let [entry] = entries(&f).await.try_into().unwrap();
    assert_eq!(
        entry["summary"],
        "Revoked · Speech and media keys · can see the accounts and plans of 2 credentials in this group"
    );
    assert_eq!(entry["subject"], json!({"label":"AI Model Routing"}));
    let of = entry["words"]["summary"]["of"].as_array().unwrap();
    let codes: Vec<_> = of
        .iter()
        .map(|part| part["code"].as_str().unwrap())
        .collect();
    assert_eq!(codes, ["history_revoked", "group_media", "group_list"]);
}

#[tokio::test]
async fn every_target_of_one_removal_has_its_entry() {
    let mut rows = json!([shared("a"), mail("b")]);
    for row in rows.as_array_mut().unwrap() {
        row["words"] = json!({"subject_label":"as_written","scope_label":{"code":"mail_send"}});
    }
    let mut provider = mail_module(rows);
    provider.capabilities.push("grant-revoke-fleet/v1".into());
    let f = open(provider).await;
    let targets = json!([{"module":"plexus","id":"b"},
        {"module":"plexus","id":"a","grant_id":"a".repeat(32)}]);
    revoke(&f, json!({"scope":"this_computer","targets":targets})).await;
    let two = entries(&f).await;
    assert_eq!(two.len(), 2);
    for entry in two {
        let filed = json!({"module":"plexus","code":"mail_send"});
        assert_eq!(entry["words"]["details"][1]["value"], filed);
        assert_eq!(entry["words"]["summary"]["of"][1], filed);
        assert!(entry["words"].get("subject").is_none());
        let raw: String = f
            .sql()
            .query_row(
                "SELECT entry_json FROM answer_history WHERE elicitation_id=?1",
                [entry["id"].as_str().unwrap()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(raw.matches("mail_send").count(), 1, "{raw}");
        assert!(serde_json::from_str::<Value>(&raw)
            .unwrap()
            .get("words")
            .is_none());
    }

    // Removing it on all computers asks for more than before. Asked again, it
    // is the same removal.
    let everywhere = json!({"scope":"all_computers",
        "targets":[{"module":"plexus","id":"a","grant_id":"a".repeat(32)}]});
    for _ in 0..2 {
        let reply = revoke(&f, everywhere.clone()).await;
        assert_eq!(reply["results"][0]["outcome"], "pending");
        let all = entries(&f).await;
        assert_eq!(all.len(), 3);
        assert_eq!(all[0]["choice"]["id"], "all_computers");
        assert_eq!(all[0]["details"][3]["value"], "All computers");
    }
}

#[tokio::test]
async fn the_outcome_decides_whether_there_is_an_entry() {
    let reply = |outcome: Value| Answer::Reply(outcome);
    for (durable, ready, answer, outcome, count) in [
        (
            true,
            true,
            reply(json!({"outcome":"revoked"})),
            "revoked",
            1,
        ),
        (
            true,
            true,
            reply(json!({"outcome":"revoked","stopping":true})),
            "stopping",
            1,
        ),
        (true, true, Answer::Lost, "pending", 1),
        (true, false, Answer::Lost, "pending", 1),
        (
            false,
            true,
            reply(json!({"outcome":"revoked"})),
            "revoked",
            1,
        ),
        (
            true,
            true,
            reply(json!({"outcome":"not_found"})),
            "already_gone",
            0,
        ),
        (false, true, Answer::Refused("no"), "refused", 0),
        (false, true, Answer::Lost, "module_unreachable", 0),
    ] {
        let mut provider = Provider::new("plexus", json!([mail("mail")]));
        if durable {
            provider = provider.durable();
        }
        provider.ready = ready;
        provider.revoke = answer;
        for targets in [false, true] {
            let f = open(provider.clone()).await;
            let mut target = json!({"module":"plexus","id":"mail"});
            if targets {
                target = json!({"scope":"this_computer","targets":[target]});
            }
            let result = revoke(&f, target).await;
            let result = if targets {
                &result["results"][0]
            } else {
                &result
            };
            // Without a list, a batch can't check what it would remove.
            if !ready && targets {
                assert_eq!(result["outcome"], "module_unreachable");
                assert!(entries(&f).await.is_empty());
                continue;
            }
            assert_eq!(result["outcome"], outcome);
            assert_eq!(
                entries(&f).await.len(),
                count,
                "{outcome} targets={targets}"
            );
        }
    }
}

/// A module that removes a permission the moment it hears of it, by a call or over the
/// message bus.
struct Prompt {
    module: Runtime,
    heard: Mutex<Vec<&'static str>>,
}

#[async_trait]
impl PermissionsRuntime for Prompt {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        self.module.catalog().await
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        if method != "permissions.revoke" {
            return self.module.call(module, method, params).await;
        }
        let mut heard = self.heard.lock().unwrap();
        heard.push("call");
        Ok(match heard.len() {
            1 => json!({"outcome":"revoked","message":"Turned off Calendar too."}),
            _ => json!({"outcome":"not_found"}),
        })
    }
}

#[async_trait]
impl GrantRevokePublisher for Prompt {
    async fn publish(&self, _: &cingulate_store::GrantRevoke) -> Result<(), String> {
        self.heard.lock().unwrap().push("bus");
        Ok(())
    }
}

/// If the event came first, the call would find nothing to remove: the person would
/// read that the permission had been gone before, without the module's message, and the
/// history would miss the removal.
#[tokio::test]
async fn the_module_is_called_before_it_hears_of_the_removal_over_the_bus() {
    let target = json!({"module":"plexus","id":"mail"});
    for targets in [false, true] {
        let module = Arc::new(Prompt {
            module: Runtime::new(vec![mail_module(json!([mail("mail")]))]),
            heard: Mutex::default(),
        });
        let f = DurableFixture::open(module.clone(), false).await;
        f.handler.set_grant_revoke_publisher(module.clone());
        let params = if targets {
            json!({"scope":"this_computer","targets":[target]})
        } else {
            target.clone()
        };
        let reply = revoke(&f, params).await;
        let result = if targets {
            &reply["results"][0]
        } else {
            &reply
        };
        assert_eq!(result["outcome"], "revoked", "{reply}");
        assert_eq!(result["message"], "Turned off Calendar too.");
        assert_eq!(*module.heard.lock().unwrap(), ["call", "bus"]);
        assert_eq!(entries(&f).await.len(), 1);
    }
}

/// Two pages can ask for the same removal at once. If the second call overtook the
/// first, each would find that the other one had removed it.
#[tokio::test]
async fn two_removals_at_once_leave_one_entry() {
    use tokio::sync::Notify;

    #[derive(Default)]
    struct Overtaking {
        calls: usize,
        removed: bool,
    }
    struct Service {
        module: Runtime,
        state: Mutex<Overtaking>,
        second: Notify,
    }

    #[async_trait]
    impl PermissionsRuntime for Service {
        async fn catalog(&self) -> Result<PermissionsCatalog, String> {
            self.module.catalog().await
        }

        async fn call(
            &self,
            module: &str,
            method: &str,
            params: Value,
        ) -> Result<Value, PermissionsCallError> {
            if method != "permissions.revoke" {
                return self.module.call(module, method, params).await;
            }
            let first = {
                let mut state = self.state.lock().unwrap();
                state.calls += 1;
                state.calls == 1
            };
            if first {
                // Give the second call time to overtake this one.
                let wait = std::time::Duration::from_millis(200);
                let _ = tokio::time::timeout(wait, self.second.notified()).await;
            }
            let gone = std::mem::replace(&mut self.state.lock().unwrap().removed, true);
            if !first {
                self.second.notify_one();
            }
            Ok(json!({"outcome": if gone { "not_found" } else { "revoked" }}))
        }
    }

    let target = json!({"module":"plexus","id":"mail"});
    for params in [
        target.clone(),
        json!({"scope":"this_computer","targets":[target]}),
    ] {
        let service = Arc::new(Service {
            module: Runtime::new(vec![mail_module(json!([mail("mail")]))]),
            state: Mutex::default(),
            second: Notify::new(),
        });
        let f = DurableFixture::open(service.clone(), false).await;
        tokio::join!(revoke(&f, params.clone()), revoke(&f, params));
        assert_eq!(service.state.lock().unwrap().calls, 2);
        assert_eq!(entries(&f).await.len(), 1);
    }
}

#[tokio::test]
async fn a_service_that_hangs_holds_up_no_other_removal() {
    struct Hanging {
        module: Runtime,
        called: tokio::sync::Notify,
    }

    #[async_trait]
    impl PermissionsRuntime for Hanging {
        async fn catalog(&self) -> Result<PermissionsCatalog, String> {
            self.module.catalog().await
        }

        async fn call(
            &self,
            module: &str,
            method: &str,
            params: Value,
        ) -> Result<Value, PermissionsCallError> {
            if method == "permissions.revoke" && params["id"] == "slow" {
                self.called.notify_one();
                std::future::pending::<()>().await;
            }
            self.module.call(module, method, params).await
        }
    }

    let service = Arc::new(Hanging {
        module: Runtime::new(vec![mail_module(json!([mail("mail"), mail("slow")]))]),
        called: tokio::sync::Notify::new(),
    });
    let f = DurableFixture::open(service.clone(), false).await;
    let remove = |id: &str| revoke(&f, json!({"module":"plexus","id":id}));
    let other = async {
        service.called.notified().await;
        let limit = std::time::Duration::from_secs(2);
        tokio::time::timeout(limit, remove("mail")).await
    };
    tokio::select! {
        _ = remove("slow") => panic!("the service doesn't answer"),
        reply = other => assert_eq!(reply.expect("removed at once")["outcome"], "revoked"),
    }
}

#[tokio::test]
async fn closing_the_page_during_the_call_still_records_the_removal_before_publication() {
    use subc_client_rs::test_support::ModuleHarness;
    use tokio::sync::Notify;

    struct Delayed {
        module: Runtime,
        called: Notify,
        answer: Notify,
        publishing: Notify,
        published: Notify,
    }

    #[async_trait]
    impl PermissionsRuntime for Delayed {
        async fn catalog(&self) -> Result<PermissionsCatalog, String> {
            self.module.catalog().await
        }

        async fn call(
            &self,
            module: &str,
            method: &str,
            params: Value,
        ) -> Result<Value, PermissionsCallError> {
            if method == "permissions.revoke" {
                self.called.notify_one();
                self.answer.notified().await;
            }
            self.module.call(module, method, params).await
        }
    }

    #[async_trait]
    impl GrantRevokePublisher for Delayed {
        async fn publish(&self, _: &cingulate_store::GrantRevoke) -> Result<(), String> {
            self.publishing.notify_one();
            self.published.notified().await;
            Ok(())
        }
    }

    let target = json!({"module":"plexus","id":"mail"});
    for params in [
        target.clone(),
        json!({"scope":"this_computer","targets":[target]}),
    ] {
        let delayed = Arc::new(Delayed {
            module: Runtime::new(vec![mail_module(json!([mail("mail")]))]),
            called: Notify::new(),
            answer: Notify::new(),
            publishing: Notify::new(),
            published: Notify::new(),
        });
        let f = DurableFixture::open(delayed.clone(), false).await;
        f.handler.set_grant_revoke_publisher(delayed.clone());
        let mut daemon = ModuleHarness::start(
            |_| permissions::RoutedPermissions(f.handler.clone()),
            [OperatorAnswer::Confirmed],
        )
        .await;
        let route = daemon.bind_route(phone()).await;
        let body = json!({"method":"permissions.revoke","params":params});
        let corr = daemon
            .send_request(route, serde_json::to_vec(&body).unwrap())
            .await;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            // Confirm on the device, then cancel while the service is answering.
            daemon.next_frame().await.unwrap();
            delayed.called.notified().await;
            daemon.cancel_request(route, corr).await;
            let reply = daemon.read_reply(route, corr).await;
            assert_eq!(
                serde_json::from_slice::<Value>(&reply.body).unwrap()["code"],
                "cancelled"
            );
            delayed.answer.notify_one();
            delayed.publishing.notified().await;
            let history = entries(&f).await;
            delayed.published.notify_one();
            assert_eq!(history.len(), 1);
            assert_eq!(history[0]["kind"], "permission_removed");
            assert_eq!(history[0]["answeredBy"]["device"], PHONE);
        })
        .await
        .expect("the stored removal must finish after cancellation");
        daemon.shutdown().await;
    }
}

#[tokio::test]
async fn a_declined_check_and_an_unknown_module_have_no_entry() {
    let f = open(mail_module(json!([mail("mail"), denial()]))).await;
    for id in ["mail", "deny"] {
        let target = json!({"module":"plexus","id":id});
        for params in [
            target.clone(),
            json!({"scope":"this_computer","targets":[target]}),
        ] {
            let no = OperatorAnswer::Refused {
                refusal: OperatorRefusal::Declined,
                reason: "declined".into(),
            };
            let reply = routed_revoke(&f.handler, phone(), params, Some(no))
                .await
                .unwrap();
            assert!(reply.to_string().contains("operator_confirmation_declined"));
        }
    }
    let unknown = json!({"module":"nobody","id":"mail"});
    let reply = routed_revoke(&f.handler, phone(), unknown, None)
        .await
        .unwrap();
    assert_eq!(reply["code"], "not_a_provider");
    assert_eq!(entries(&f).await, Vec::<Value>::new());
}

#[tokio::test]
async fn asking_again_for_a_removal_that_waits_writes_nothing() {
    // The module can't be reached, first with a list and then without one.
    for listed in [true, false] {
        let mut provider = mail_module(json!([mail("mail")]));
        provider.revoke = Answer::Lost;
        provider.ready = listed;
        let f = open(provider).await;
        let target = json!({"module":"plexus","id":"mail"});
        for _ in 0..3 {
            assert_eq!(revoke(&f, target.clone()).await["outcome"], "pending");
        }
        let all = entries(&f).await;
        assert_eq!(all.len(), 1, "listed={listed}");
        let summary = if listed {
            "Revoked · Send email from this account"
        } else {
            "Revoked · a permission Approvals couldn't read in Service Connections"
        };
        assert_eq!(all[0]["summary"], summary);
        assert_eq!(all[0].get("subject").is_some(), listed);
        assert_eq!(all[0].get("was").is_some(), listed);
    }
}

#[tokio::test]
async fn a_removal_counts_even_if_its_entry_cannot_be_written() {
    let provider = mail_module(json!([mail("mail")]));
    let f = open(provider).await;
    f.sql()
        .execute_batch(
            "CREATE TRIGGER broken BEFORE INSERT ON answer_history \
             BEGIN SELECT RAISE(ABORT,'broken'); END",
        )
        .unwrap();
    let reply = revoke(&f, json!({"module":"plexus","id":"mail"})).await;
    assert_eq!(reply, json!({"outcome":"revoked"}));
    assert!(entries(&f).await.is_empty());
}

#[tokio::test]
async fn other_holders_are_named_as_on_the_permissions_page() {
    let holders = [
        (
            json!({"kind":"project","project_root":"/Users/zoe/garden"}),
            json!({"label":"Everyone in garden","project":"garden"}),
        ),
        (
            json!({"kind":"module","module_id":"broca"}),
            json!({"label":"broca"}),
        ),
        (
            json!({"kind":"enrolled","name":"sign-in","label":"Sign-in for Pi"}),
            json!({"label":"Sign-in for Pi"}),
        ),
        (json!({"kind":"operator"}), json!({"label":"You"})),
        (
            json!({"kind":"worker","agent_id":"agent-cedar"}),
            json!({"label":"agent-cedar","agentId":"agent-cedar","headAgentId":"agent-cedar","viaWorker":true}),
        ),
        (json!({"kind":"something new"}), Value::Null),
    ];
    for (holder, subject) in holders {
        let mut row = row("plexus", "mail", "agent-cedar");
        row["holder"] = holder;
        let f = open(mail_module(json!([row]))).await;
        revoke(&f, json!({"module":"plexus","id":"mail"})).await;
        let all = entries(&f).await;
        assert_eq!(all[0].get("subject").cloned().unwrap_or_default(), subject);
    }
}

/// The disk can be full after the first of several removals. The others then say so for
/// themselves: an error for the whole call would say that nothing was removed.
#[tokio::test]
async fn a_removal_that_cannot_be_saved_hides_none_of_the_others() {
    for (fails, removed) in [("b", vec!["a", "c"]), ("a", vec![])] {
        let f = open(mail_module(json!([mail("a"), mail("b"), mail("c")]))).await;
        f.sql()
            .execute_batch(&format!(
                "CREATE TRIGGER full BEFORE INSERT ON grant_revokes WHEN NEW.grant_id='{fails}'
                 BEGIN SELECT RAISE(ABORT,'full'); END"
            ))
            .unwrap();
        let targets = ["a", "b", "c"].map(|id| json!({"module":"plexus","id":id}));
        let params = json!({"scope":"this_computer","targets":targets});
        let yes = Some(OperatorAnswer::Confirmed);
        let reply = routed_revoke(&f.handler, phone(), params, yes).await;
        assert_eq!(entries(&f).await.len(), removed.len());
        if removed.is_empty() {
            assert_eq!(reply.unwrap_err()["code"], "permissions_unavailable");
            continue;
        }
        let reply = reply.unwrap();
        for result in reply["results"].as_array().unwrap() {
            if removed.contains(&result["id"].as_str().unwrap()) {
                assert_eq!(result["outcome"], "revoked", "{reply}");
                continue;
            }
            assert_eq!(result["outcome"], "refused", "{reply}");
            assert_eq!(result["code"], "permissions_unavailable");
            assert_eq!(result["causes"][0]["code"], "approvals_unavailable");
            assert_eq!(result["causes"][0]["module"], "cingulate");
        }
    }
}

/// A removal that stops half-way may have reached the service.
#[tokio::test]
async fn a_removal_that_stops_is_unknown_and_not_an_error() {
    struct Stops(Runtime);
    #[async_trait]
    impl PermissionsRuntime for Stops {
        async fn catalog(&self) -> Result<PermissionsCatalog, String> {
            self.0.catalog().await
        }
        async fn call(
            &self,
            module: &str,
            method: &str,
            params: Value,
        ) -> Result<Value, PermissionsCallError> {
            assert_ne!(method, "permissions.revoke", "stops here");
            self.0.call(module, method, params).await
        }
    }
    let provider = mail_module(json!([mail("a"), mail("b")]));
    let runtime = Stops(Runtime::new(vec![provider]));
    let f = DurableFixture::open(Arc::new(runtime), false).await;
    let unknown = json!({"outcome":"module_unreachable"});
    assert_eq!(
        revoke(&f, json!({"module":"plexus","id":"a"})).await,
        unknown
    );
    let targets = ["a", "b"].map(|id| json!({"module":"plexus","id":id}));
    let reply = revoke(&f, json!({"scope":"this_computer","targets":targets})).await;
    let results = reply["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    for (result, id) in results.iter().zip(["a", "b"]) {
        assert_eq!(
            (&result["id"], &result["outcome"]),
            (&json!(id), &unknown["outcome"])
        );
    }
}
