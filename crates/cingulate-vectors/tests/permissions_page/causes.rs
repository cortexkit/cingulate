use std::sync::Arc;

use serde_json::{json, Value};
use subc_client_rs::{
    test_support::{ModuleHarness, OperatorAnswer},
    HandlerOutcome,
};
use subc_protocol::Principal;

use crate::{
    causes,
    served_permissions::{bind, row, Provider, RoutedPermissions, Runtime},
    support, whole_corpus,
};

#[tokio::test]
async fn the_cause_samples_match_real_refusals() {
    whole_corpus::check(&support::corpus(causes::CORPUS), causes::generate().await);
}

#[tokio::test]
async fn an_ineligible_route_gets_no_detail() {
    let fixture = support::Fixture::open(None).await;
    let reply = causes::call(
        &fixture.handler,
        &support::owner(),
        "consent.preview_open",
        json!({
            "elicitationId":"el-1", "clientFeatures":["transient-preview"],
        }),
    )
    .await;
    assert_eq!(
        reply,
        HandlerOutcome::Error {
            code: "elicitation_operator_required".into(),
            message: "operator surface required".into(),
        }
    );
}

/// These calls put their own words on a failed database, and the reason must survive that.
#[tokio::test]
async fn a_permission_call_that_cannot_write_says_why() {
    let fixture = support::Fixture::open(None).await;
    let grants = json!([row("plexus", "grt-1", "agent-cedar")]);
    let provider = Provider::new("plexus", grants).durable();
    (fixture.handler).set_permissions_runtime(Arc::new(Runtime::new(vec![provider])));
    const FULL: &str = "BEGIN INSERT INTO filler VALUES (zeroblob(1048576)); END;";
    fixture
        .sql()
        .execute_batch(&format!(
            "UPDATE went_back SET to_ms=1, noticed_at_ms=2;
             CREATE TABLE filler (body BLOB);
             CREATE TRIGGER full_removals BEFORE INSERT ON grant_revokes {FULL}
             CREATE TRIGGER full_notice BEFORE UPDATE ON went_back {FULL}"
        ))
        .unwrap();
    fixture.handler.limit_database_pages().await.unwrap();

    let served = RoutedPermissions(fixture.handler.clone());
    let mut daemon = ModuleHarness::start(|_| served, [OperatorAnswer::Confirmed]).await;
    // Only a phone or computer with a complete device id may say that the notice was seen.
    let callosum = Principal::Reserved {
        module_id: "callosum".into(),
    };
    let phone = bind(callosum, "fed-phone:0123456789abcdef0123456789abcdef");
    let phone = daemon.bind_route(phone).await;
    for (method, params) in [
        (
            "permissions.revoke",
            json!({"module":"plexus","id":"grt-1"}),
        ),
        ("permissions.went_back_seen", json!({"noticed_at_ms":2})),
    ] {
        let body = json!({"method":method,"params":params}).to_string();
        let corr = daemon.send_request(phone, body.into_bytes()).await;
        let reply = daemon.read_reply(phone, corr).await;
        let reply: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(
            reply["code"], "permissions_unavailable",
            "{method}: {reply}"
        );
        assert_eq!(
            causes::codes(&reply["detail"]),
            ["approvals_unavailable", "disk_full"],
            "{method}"
        );
    }
    daemon.shutdown().await;
}
