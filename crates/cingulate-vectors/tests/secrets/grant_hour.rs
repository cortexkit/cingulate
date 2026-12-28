use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::Value;

use crate::{grant_hour, support, whole_corpus};

#[tokio::test]
async fn grant_hour_samples_match_the_live_handler() {
    whole_corpus::check(
        &support::corpus(grant_hour::CORPUS),
        grant_hour::generate().await,
    );
}

#[tokio::test]
async fn of_two_yeses_at_once_only_the_first_is_an_answer_and_is_published() {
    let (replies, again, vault_reads, waiting) = grant_hour::two_yeses_at_once().await;
    let results = replies.map(|reply| reply["reply"]["result"].clone());
    let won = usize::from(results[0]["ok"] != true);
    assert_eq!(results[won]["alreadyAnswered"], false, "{results:?}");
    assert_eq!(results[1 - won]["code"], "conflict", "{results:?}");

    let again = again.map(|reply| reply["reply"]["result"].clone());
    assert_eq!(again[won]["alreadyAnswered"], true, "{again:?}");
    assert_eq!(again[1 - won]["code"], "conflict", "{again:?}");

    let read = &vault_reads["reply"]["result"];
    let container = URL_SAFE_NO_PAD
        .decode(read["grant_container_b64url"].as_str().unwrap())
        .unwrap();
    let container: Value = serde_json::from_slice(&container).unwrap();
    assert_eq!(waiting, std::slice::from_ref(&container));
    let answered = &results[won]["elicitation"]["answeredAtMs"];
    assert_eq!(read["answered_at_ms"], *answered);
    let signed_before_ms = [0, 1000][won];
    assert_eq!(
        container["record"]["issued_at_ms"].as_i64().unwrap() + signed_before_ms,
        answered.as_i64().unwrap()
    );
}
