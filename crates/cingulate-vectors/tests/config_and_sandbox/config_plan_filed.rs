use serde_json::Value;

use crate::{config_plan_filed as filed, support, whole_corpus};

#[tokio::test]
async fn the_samples_are_what_the_handler_replies() {
    let root = support::corpus(filed::CORPUS);
    whole_corpus::check(&root, filed::generate(&root).await);
}

/// An app compares the plan's digest with the one that it knows from the service's own
/// review, signs it, and the service gets it back. So every read has the filed plan.
#[tokio::test]
async fn every_app_reads_the_filed_plan_and_can_answer_it() {
    for (name, filing) in filed::FILINGS {
        let filing: Value = serde_json::from_str(filing).unwrap();
        let sample = filed::card(filing.clone()).await;
        let reads = sample["operator_reads"].as_array().unwrap();
        assert_eq!(reads.len(), 9, "three reads on each of three routes");
        for read in reads {
            let card = match read["method"].as_str().unwrap() {
                "consent.list_pending" => &read["reply"]["result"]["records"][0],
                "consent.get" => &read["reply"]["result"],
                _ => &read["item"]["card"],
            };
            assert_eq!(card["configPlan"], filing["config_plan"], "{name}");
            assert_eq!(card["changedBy"], filing["changed_by"], "{name}");
            assert_eq!(card["fieldTexts"], filing["field_texts"], "{name}");
            assert_eq!(card.get("declineDoes"), filing.get("decline_does"));
            assert_eq!(card.get("answerNote"), filing.pointer("/answer_words/note"));
            assert!(card.get("expiresAtMs").is_none(), "the card waits");
        }
        let answers = sample["answers"].as_array().unwrap();
        assert_eq!(answers.len(), 6, "both answers on each of three routes");
        for answer in answers {
            assert_eq!(answer["answer"]["reply"]["result"]["ok"], true, "{name}");
            let read = &answer["requester_read"]["reply"]["result"];
            let sent = &answer["answer"]["params"];
            assert_eq!(read["answered_choice_id"], sent["choiceId"]);
            assert_eq!(read.get("statement"), sent.get("statement"));
        }
        let older = &sample["app_without_config_plan_files"]["reply"]["result"]["configPlan"];
        assert_eq!(
            older.pointer("/other_sections/not_shown").is_some(),
            filing["config_plan"].get("files").is_some(),
            "{name}: such an app offers only a no for a plan that it can't show whole"
        );
    }
}
