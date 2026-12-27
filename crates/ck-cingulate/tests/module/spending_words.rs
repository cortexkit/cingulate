//! The spending questions as their module files them, with the facts of their texts.

use super::*;

const FILINGS: [&str; 15] = [
    include_str!("../fixtures/service-spending-words-v1/fleet.json"),
    include_str!("../fixtures/service-spending-words-v1/fonso.json"),
    include_str!("../fixtures/service-spending-words-v1/project.json"),
    include_str!("../fixtures/service-spending-words-v1/remaining.json"),
    include_str!("../fixtures/service-spending-words-v1/restored-run.json"),
    include_str!("../fixtures/service-spending-words-v1/run-once.json"),
    include_str!("../fixtures/service-spending-words-v1/run-over.json"),
    include_str!("../fixtures/service-spending-words-v1/run-remaining.json"),
    include_str!("../fixtures/service-spending-words-v1/run-step-over-total.json"),
    include_str!("../fixtures/service-spending-words-v1/search.json"),
    include_str!("../fixtures/service-spending-words-v1/several-limits.json"),
    include_str!("../fixtures/service-spending-words-v1/sign-in.json"),
    include_str!("../fixtures/service-spending-words-v1/unpriced-increase.json"),
    include_str!("../fixtures/service-spending-words-v1/unpriced.json"),
    include_str!("../fixtures/service-spending-words-v1/used-up.json"),
];

fn filings() -> impl Iterator<Item = Value> {
    FILINGS.into_iter().map(|recorded| {
        let recorded: Value = serde_json::from_str(recorded).unwrap();
        assert_eq!(recorded["method"], "consent.request");
        recorded["params"].clone()
    })
}

#[tokio::test]
async fn apps_get_the_filed_words_and_the_module_reads_its_card_without_them() {
    let f = Fixture::open(None).await;
    let module = flow_card_requester("astrocyte", false);
    for filing in filings() {
        let id = f.request(&module, filing.clone()).await;
        let card = ok(
            &f.handler,
            &operator(),
            "consent.get",
            json!({"elicitationId": id}),
        )
        .await;
        assert_eq!(card["words"], filing["words"], "{}", filing["dedup_key"]);

        let read = |params: Value| ok(&f.handler, &module, "consent.get", params);
        let by_id = read(json!({"elicitation_id": id})).await;
        assert!(by_id.get("words").is_none());
        assert_eq!(by_id["kind"], "consent");
        assert_eq!(by_id["requester_ref"], filing["requester_ref"]);
        let by_key = read(json!({"dedup_key": filing["dedup_key"]})).await;
        assert_eq!(by_key, by_id);
    }
}

#[tokio::test]
async fn after_a_lost_reply_the_same_filing_finds_its_card_and_english_only_makes_a_new_one() {
    let f = Fixture::open(None).await;
    let module = flow_card_requester("astrocyte", false);
    for filing in filings() {
        let id = f.request(&module, filing.clone()).await;
        assert_eq!(f.request(&module, filing.clone()).await, id);

        let mut english = filing.clone();
        english.as_object_mut().unwrap().remove("words");
        let new = f.request(&module, english).await;
        assert_ne!(new, id);
        let read = |params: Value| ok(&f.handler, &module, "consent.get", params);
        assert_eq!(
            read(json!({"elicitation_id": id})).await["state"],
            "withdrawn"
        );
        let open = read(json!({"dedup_key": filing["dedup_key"]})).await;
        assert_eq!(open["elicitation_id"], new);
        assert_eq!(open["state"], "pending");
    }
}
