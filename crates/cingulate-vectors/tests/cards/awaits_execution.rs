use std::fs;

use serde_json::{json, Value};

use crate::{awaits_execution, support::corpus};

#[tokio::test]
async fn awaits_execution_samples_match_the_live_handler() {
    let root = corpus(awaits_execution::CORPUS);
    for (name, bytes) in awaits_execution::generate().await {
        assert_eq!(fs::read(root.join(&name)).unwrap(), bytes, "{name}");
    }
}

/// What a person reads after a yes depends on these two members alone.
#[tokio::test]
async fn a_card_awaits_a_report_only_while_one_can_still_come() {
    let files = awaits_execution::generate().await;
    let cases: Value = serde_json::from_slice(&files["cases.json"]).unwrap();
    let shown = |case: &str, step: &str| {
        let card = &cases[case][step]["reply"]["result"];
        assert!(card["state"].is_string(), "{case} {step}: {card}");
        ["awaitsExecutionUntilMs", "execution"].map(|member| card[member].clone())
    };
    // Half an hour after the answer.
    let awaited = |case: &str| {
        let card = &cases[case]["answered"]["reply"]["result"];
        let answered = card["answeredAtMs"].as_i64().unwrap();
        [json!(answered + 1_800_000), Value::Null]
    };
    let nothing = [Value::Null, Value::Null];
    let not_executed = [Value::Null, json!("approved_not_executed")];
    let executed = [Value::Null, json!("executed")];
    for case in cases.as_object().unwrap().keys() {
        assert_eq!(shown(case, "open"), nothing, "{case}");
    }
    for case in ["reported", "command_outside_the_sandbox"] {
        assert_eq!(shown(case, "answered"), awaited(case), "{case}");
        assert_eq!(shown(case, "after_the_report"), executed, "{case}");
        assert_eq!(shown(case, "after_the_session_ended"), executed, "{case}");
    }
    let ended = "session_ended_before_a_report";
    // Approvals doesn't take the member back when the time is over. The app counts it.
    for step in ["answered", "half_an_hour_later"] {
        assert_eq!(shown(ended, step), awaited(ended), "{step}");
    }
    let card = &cases[ended]["half_an_hour_later"]["reply"]["result"];
    assert_eq!(card["servedAtMs"], card["awaitsExecutionUntilMs"]);
    assert_eq!(shown(ended, "after_the_session_ended"), not_executed);
    for case in [
        "declined",
        "a_service_that_never_reports",
        "programs_always_allowed",
    ] {
        for step in ["answered", "half_an_hour_later", "after_the_session_ended"] {
            assert_eq!(shown(case, step), nothing, "{case} {step}");
        }
    }
}
