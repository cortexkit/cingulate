#[path = "support/sandbox_escape_desktop.rs"]
mod sandbox_escape_desktop;
mod support;

use std::fs;

use ck_cingulate::DEVELOPMENT_LOCAL_OPERATOR;

#[tokio::test]
async fn desktop_sandbox_escape_vectors_match_release_handler() {
    if DEVELOPMENT_LOCAL_OPERATOR {
        // Development builds add a synthetic device ID to otherwise identical
        // desktop settlement replies. Only release builds reproduce the samples.
        let cases = sandbox_escape_desktop::cases().await;
        let device = "0".repeat(32);
        for case in [&cases["run-once-confirmed"], &cases["decline"]] {
            let card = &case["answer"]["reply"]["body"]["result"]["elicitation"];
            let record = &case["requester_get"]["reply"]["body"]["result"];
            assert_eq!(card["answeredDevice"], device);
            assert_eq!(record["answered_device"], device);
        }
    } else {
        let root = support::corpus(sandbox_escape_desktop::CORPUS);
        for (name, generated) in sandbox_escape_desktop::generate().await {
            assert_eq!(fs::read(root.join(name)).unwrap(), generated, "{name}");
        }
    }
}
