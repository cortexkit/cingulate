use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{config_plan, config_plan_authors as authors, config_plan_local, support};

fn assert_words(card: &Value, note: &str) {
    assert_eq!(
        card[note],
        "If you keep the approved ones, the file stays as it is and its new values have no effect."
    );
    let options = &card["options"];
    assert_eq!(
        options,
        &json!([
            {"id":"approve","label":"Use the new settings","effect":"choose"},
            {"id":"decline","label":"Keep the approved ones","effect":"decline"},
        ])
    );
    assert_eq!(card["default"], "decline");
    assert!(card.get("answerWords").is_none());
    assert!(card.get("answer_words").is_none());
}

fn operator_card(read: &Value) -> &Value {
    match read["method"].as_str().unwrap() {
        "consent.list_pending" => &read["reply"]["result"]["records"][0],
        "consent.get" => &read["reply"]["result"],
        "consent.watch_pending" => &read["item"]["card"],
        method => panic!("unexpected operator read: {method}"),
    }
}

#[tokio::test]
async fn the_note_and_labels_travel_together_on_every_route() {
    let filing = authors::with_answer_words(authors::filing());
    let sample = authors::card(filing.clone()).await;
    let reads = sample["operator_reads"].as_array().unwrap();
    assert_eq!(reads.len(), 9);
    for read in reads {
        assert_eq!(read["params"]["clientFeatures"], json!(["config-plan"]));
        let card = operator_card(read);
        assert_words(card, "answerNote");
        assert_eq!(card["changedBy"], filing["changed_by"]);
        assert_eq!(card["configPlan"], filing["config_plan"]);
    }

    for (choice, label) in [
        ("approve", "Use the new settings"),
        ("decline", "Keep the approved ones"),
    ] {
        let sample = authors::answered(choice, filing.clone()).await;
        let card = &sample["answer"]["reply"]["result"]["elicitation"];
        assert_words(card, "answerNote");
        assert_eq!(card["answeredChoiceId"], choice);
        assert_eq!(card["changedBy"], filing["changed_by"]);
        let requester = &sample["requester_read"]["reply"]["result"];
        assert_words(requester, "answer_note");
        assert_eq!(requester["changed_by"], filing["changed_by"]);
        let history = &sample["history"]["reply"]["result"]["entries"];
        assert_eq!(history.as_array().unwrap().len(), 1);
        assert_eq!(history[0]["choice"]["label"], label);
    }
}

#[tokio::test]
async fn the_decline_code_is_served_on_all_operator_routes() {
    let filing = authors::project_file();
    let sample = authors::card(filing.clone()).await;
    let reads = sample["operator_reads"].as_array().unwrap();
    for route in ["phone", "paired_desktop", "local_desktop"] {
        for method in [
            "consent.get",
            "consent.list_pending",
            "consent.watch_pending",
        ] {
            let read = reads
                .iter()
                .find(|read| read["route"] == route && read["method"] == method)
                .unwrap();
            assert_eq!(read["params"]["clientFeatures"], json!(["config-plan"]));
            let card = operator_card(read);
            assert_eq!(card["declineDoes"], "leaves_the_file");
            assert!(card.get("decline_does").is_none());
            assert_eq!(card["configPlan"], filing["config_plan"]);
            assert_words(card, "answerNote");
        }
    }
}

#[tokio::test]
async fn a_decline_code_without_a_note_is_read_back_by_the_filer() {
    let sample = authors::answered("decline", authors::user_file()).await;
    let app = &sample["answer"]["reply"]["result"]["elicitation"];
    assert_eq!(app["declineDoes"], "restores_the_file");
    assert_eq!(app["answeredChoiceId"], "decline");
    assert_eq!(app["options"][1]["label"], "Decline");
    assert!(app.get("answerNote").is_none());
    let requester = &sample["requester_read"]["reply"]["result"];
    assert_eq!(requester["decline_does"], "restores_the_file");
    assert!(requester.get("declineDoes").is_none());
    assert!(requester.get("answer_note").is_none());
}

#[tokio::test]
async fn refiling_supplies_a_missing_decline_code_and_keeps_the_first_one() {
    let f = support::Fixture::open(None).await;
    let (filer, phone) = (config_plan::filer(), config_plan::phone());
    let plain = authors::filing();
    let id = f.request(&filer, plain.clone()).await;
    let before = f.ok(&phone, "consent.get", config_plan::get(&id)).await;
    assert!(before.get("declineDoes").is_none());

    let mut filed = plain.clone();
    filed["decline_does"] = json!("a_future_code2");
    assert_eq!(f.request(&filer, filed.clone()).await, id);
    let after = authors::list(&f).await;
    assert_eq!(
        after["reply"]["result"]["records"][0]["declineDoes"],
        "a_future_code2"
    );

    filed["decline_does"] = json!("restores_the_file");
    for repeat in [filed, plain] {
        assert_eq!(f.request(&filer, repeat).await, id);
        assert_eq!(authors::list(&f).await, after, "including the revision");
    }
}

#[tokio::test]
async fn refiling_with_other_authors_does_not_change_the_card() {
    let f = support::Fixture::open(None).await;
    let filer = config_plan::filer();
    let mut params = authors::filing();
    let id = f.request(&filer, params.clone()).await;
    let before = authors::list(&f).await;
    assert_eq!(
        before["reply"]["result"]["records"][0]["changedBy"],
        params["changed_by"]
    );
    params["changed_by"][0]["authors"][0]["by"] = json!("command");
    assert_eq!(f.request(&filer, params).await, id);
    assert_eq!(authors::list(&f).await, before, "including the revision");
}

#[tokio::test]
async fn refiling_without_answer_words_does_not_reset_the_labels() {
    let sample = authors::unchanged().await;
    let filings = &sample["filings"];
    assert_eq!(filings[0]["reply"], filings[1]["reply"]);
    assert_eq!(sample["before"], sample["after"], "including the revision");
    assert_words(
        &sample["after"]["reply"]["result"]["records"][0],
        "answerNote",
    );
}

#[tokio::test]
async fn the_first_authors_and_answer_words_arrive_in_place() {
    let sample = authors::added_in_place().await;
    let filings = &sample["filings"];
    assert_eq!(filings[0]["reply"], filings[1]["reply"]);
    let items = &sample["watch"]["items"];
    let (old, new) = (&items[0]["card"], &items[1]["card"]);
    assert_eq!(items[1]["type"], "changed");
    assert_ne!(items[0]["cursor"], items[1]["cursor"]);
    assert_eq!(old["elicitationId"], new["elicitationId"]);
    for field in ["changedBy", "answerNote"] {
        assert!(old.get(field).is_none());
    }
    assert_eq!(old["options"][0]["label"], "Approve");
    assert_eq!(old["options"][1]["label"], "Decline");
    assert_eq!(new["changedBy"], filings[1]["params"]["changed_by"]);
    assert!(new.get("replaces").is_none());
    assert_words(new, "answerNote");
}

#[tokio::test]
async fn display_members_leave_the_signed_statement_and_digests_unchanged() {
    let plain = authors::without_authors(authors::filing());
    let both = authors::with_answer_words(authors::filing());
    let mut with_code = plain.clone();
    with_code["decline_does"] = json!("a_future_code2");
    let mut baseline = None;
    for params in [
        plain.clone(),
        authors::filing(),
        authors::with_answer_words(plain.clone()),
        both,
        with_code,
    ] {
        let f = support::Fixture::open(None).await;
        let id = f.request(&config_plan::filer(), params).await;
        let answer = config_plan_local::signed_answer(&id, "approve", false);
        let answered = f
            .ok(&config_plan::phone(), "consent.answer", answer.clone())
            .await;
        assert_eq!(answered["ok"], true);
        let record = f
            .ok(
                &config_plan::filer(),
                "consent.get",
                json!({"elicitation_id":id}),
            )
            .await;
        assert_eq!(record["config_plan"], plain["config_plan"]);
        assert_eq!(record["statement"], answer["statement"]);
        assert_eq!(record["signature_b64url"], answer["signature_b64url"]);
        let statement = URL_SAFE_NO_PAD
            .decode(answer["statement"].as_str().unwrap())
            .unwrap();
        let audit: String = f.sql().query_row(
            "SELECT statement_sha256 FROM config_plan_audit WHERE elicitation_id=?1 AND answer_seq=1",
            [&id], |row| row.get(0),
        ).unwrap();
        assert_eq!(audit, format!("{:x}", Sha256::digest(statement)));
        let signed = (record["statement"].clone(), audit);
        assert_eq!(&signed, baseline.get_or_insert_with(|| signed.clone()));
    }
}

#[tokio::test]
async fn reopened_card_keeps_words_but_a_replacement_has_its_own() {
    let f = support::Fixture::open(None).await;
    let (filer, phone) = (config_plan::filer(), config_plan::phone());
    let params = authors::with_answer_words(authors::filing());
    let id = f.request(&filer, params.clone()).await;
    let answer = config_plan_local::signed_answer(&id, "approve", false);
    assert_eq!(f.ok(&phone, "consent.answer", answer).await["ok"], true);
    f.ok(
        &filer,
        "consent.report_unverified",
        json!({"elicitation_id":id,"answer_seq":1,"code":"signature"}),
    )
    .await;

    let mut other_words = params.clone();
    other_words["answer_words"]["decline"] = json!("Reject the new settings");
    assert_eq!(f.request(&filer, other_words).await, id);
    let reopened = f.ok(&phone, "consent.get", config_plan::get(&id)).await;
    assert_eq!(reopened["round"], 1);
    assert_eq!(reopened["changedBy"], params["changed_by"]);
    assert_words(&reopened, "answerNote");

    let mut replacement = authors::without_authors(authors::filing());
    replacement["config_plan"]["base_revision"] = json!("43");
    let new_id = f.request(&filer, replacement).await;
    assert_ne!(new_id, id);
    let card = f.ok(&phone, "consent.get", config_plan::get(&new_id)).await;
    assert_eq!(card["replaces"], json!([id]));
    assert!(card.get("changedBy").is_none());
    assert!(card.get("answerNote").is_none());
    assert_eq!(card["options"][1]["label"], "Decline");
}
