use serde_json::json;
use subc_client_rs::HandlerOutcome;

use crate::{causes, support, whole_corpus};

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
