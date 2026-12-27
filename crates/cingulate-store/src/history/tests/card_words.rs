use super::*;

fn sample(case: &str) -> Value {
    let samples: Value = serde_json::from_str(include_str!(
        "../../../../../test-vectors/card-words-v1/cards.json"
    ))
    .unwrap();
    samples[case]["request"]["params"].clone()
}

#[test]
fn history_keeps_only_words_for_the_texts_it_records() {
    let f = Scratch::new();
    let mut body = sample("picks-file");
    body["facts"] = json!([
        {"label":"Site","value":"example.com"}, {"label":"Code digest","value":"ab".repeat(32)},
        {"label":"Calendar","value":"Work"}
    ]);
    body["words"]["facts"] = json!([
        {"label":{"code":"site"},"value":"as_written"},
        {"label":{"code":"code_digest"},"value":"as_written"},
        {"label":{"code":"calendar"},"value":"as_written"}
    ]);
    let id = f.file(body.clone());
    f.db()
        .answer_with_card_picks(
            &id,
            "allow",
            AnswerProvenance {
                device: Some(PHONE),
                surface: None,
            },
            None,
            None,
            CardPicksAnswer {
                selections: Some(&json!({"calendars":["work"]})),
                digest: Some(&body["picks_digest"]),
                ..CardPicksAnswer::default()
            },
            1001,
        )
        .unwrap();
    let entry = f.entry(&id);
    let word = &body["words"];
    assert_eq!(entry["picked"], json!(["Work calendars"]));
    assert_eq!(
        entry["said"]["card"],
        json!({
            "title":word["title"], "prompt":word["prompt"], "target":word["target"],
            "facts":[word["facts"][0],word["facts"][2]],
            "options":{"allow":word["options"]["allow"]},
            "picks":{"calendars":{"rows":{"work":{"label":"as_written"}}}}
        })
    );
    assert!(f.shown()[0].get("said").is_none());
}

#[test]
fn oversized_card_words_do_not_displace_history_phrases() {
    let f = Scratch::new();
    let mut body = sample("automation-file");
    // The English is small enough to stay whole. The card's facts alone do not
    // fit beside it, but the history's own facts about the package do.
    let part = json!({"written":"x".repeat(400)});
    let nested = json!({"join":"lines","of":vec![part; 32]});
    body["words"]["prompt"] = json!({"join":"paragraphs","of":[nested.clone(), nested]});
    let id = f.file(body);
    f.answer(&id, "deny", 1001).unwrap();
    let entry = f.entry(&id);
    assert!(entry.get("shortened").is_none());
    assert_eq!(entry["said"]["summary"]["c"], "install_package");
    assert!(entry["said"].get("card").is_none());
}

#[test]
fn shortening_keeps_only_english_rather_than_words_for_cut_text() {
    let f = Scratch::new();
    let mut body = sample("spending-file");
    body["prompt"] = json!("A long explanation. ".repeat(1024));
    let id = f.file(body);
    f.answer(&id, "deny", 1001).unwrap();
    let entry = f.entry(&id);
    assert_eq!(entry["shortened"], true);
    assert!(entry.get("said").is_none());
    assert!(entry["prompt"].as_str().unwrap().ends_with('…'));
}
