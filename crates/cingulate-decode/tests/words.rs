use cingulate_decode::{words, AccessRequest, ConsentRequest, Refusal};
use serde_json::{json, Value};

fn card() -> Value {
    json!({
        "kind": "consent", "title": "Read a page?", "prompt": "Read the example.com page?",
        "target": {"kind": "site", "label": "example.com"},
        "options": [{"id": "no", "label": "Don't read", "effect": "decline"}],
        "default": "no", "urgency": "normal", "on_expiry": "deny", "late_execution": "notify_only",
        "material_damage": false, "scope": {}, "facts": [{"label": "Page", "value": "Home"}],
        "words": {"title": {"code": "read_page"}, "prompt": "as_written",
            "target": {"label": "as_written"}, "options": {"no": {"label": {"code": "dont_read"}}},
            "facts": [{"label": {"code": "page"}, "value": "as_written"}]}
    })
}

fn refused(body: Value, path: &str, reason: &str) -> Refusal {
    let refusal = ConsentRequest::decode(body).unwrap_err();
    assert_eq!(refusal.code, "elicitation_invalid_request");
    assert_eq!(refusal.reason, Some(reason));
    assert!(refusal.message.starts_with(path), "{refusal}");
    refusal
}

#[test]
fn text_without_words_is_refused_at_the_text_path() {
    let mut body = card();
    assert!(ConsentRequest::decode(body.clone()).is_ok());
    body["words"]["facts"][0]
        .as_object_mut()
        .unwrap()
        .remove("value");
    refused(body, "words.facts[0].value", "words_incomplete");
}

#[test]
fn words_without_text_are_refused_at_the_extra_path() {
    let mut body = card();
    body["words"]["facts"]
        .as_array_mut()
        .unwrap()
        .push(json!({"label":"as_written","value":"as_written"}));
    refused(body, "words.facts[1]", "words_incomplete");
    let mut body = card();
    body["words"]["options"]["no"]["detail"] = json!("as_written");
    refused(body, "words.options.no.detail", "words_incomplete");
}

#[test]
fn an_empty_text_can_leave_its_words_out() {
    let mut body = card();
    body["facts"][0]["value"] = json!("");
    body["words"]["facts"][0]
        .as_object_mut()
        .unwrap()
        .remove("value");
    ConsentRequest::decode(body).unwrap();
}

#[test]
fn a_thing_without_a_name_is_refused() {
    let mut body = card();
    body["words"]["title"]["values"] = json!({"site": {"id":"example.com"}});
    refused(body, "words.title is invalid", "envelope_invalid");
}

#[test]
fn unknown_text_inside_of_is_refused() {
    for unknown in [
        json!({"literal": "this isn't written"}),
        json!("as_written"),
        json!({"code":"read","group":"other"}),
    ] {
        let mut body = card();
        body["words"]["prompt"] = json!({"join":"sentences", "of":[{"code":"read"}, unknown]});
        refused(body, "words.prompt is invalid", "envelope_invalid");
    }
}

#[test]
fn the_rules_of_a_text_hold_inside_a_join_too() {
    let nested = |part: Value| {
        let mut body = card();
        body["words"]["prompt"] = json!({"join":"sentences", "of":[part, {"code":"read"}]});
        body
    };
    let unknown_join = json!({"join":"stars", "of":[{"code":"read"}]});
    refused(
        nested(unknown_join),
        "words.prompt is invalid",
        "envelope_invalid",
    );
    // Facts without a value may be left out or be empty.
    let request = ConsentRequest::decode(nested(json!({"code":"open", "values":{}}))).unwrap();
    assert_eq!(
        request.words.unwrap()["prompt"]["of"][0],
        json!({"code":"open"})
    );
}

#[test]
fn joins_and_written_parts_have_the_common_text_bounds() {
    let mut body = card();
    let part = json!({"written": "é".repeat(400)});
    let join = json!({"join":"commas", "of": vec![part; 32]});
    body["words"]["prompt"] = json!({"join":"sentences", "of": [join.clone()]});
    assert!(ConsentRequest::decode(body.clone()).is_ok());
    body["words"]["prompt"]["of"][0]["of"][0] = join;
    refused(body, "words.prompt is invalid", "envelope_invalid");
    for of in [
        json!([]),
        json!(vec![json!({"code":"read"}); 33]),
        json!([{"written":"line\nbreak"}]),
        json!([{"written":"é".repeat(401)}]),
    ] {
        let mut body = card();
        body["words"]["prompt"] = json!({"join":"lines", "of":of});
        refused(body, "words.prompt is invalid", "envelope_invalid");
    }
}

#[test]
fn preview_notes_are_phrases_and_need_a_preview() {
    let mut body = card();
    body["words"]["preview_notes"] = json!([{"code":"preview_was_cut"}]);
    refused(body.clone(), "words.preview_notes", "words_incomplete");
    body["transient_preview"] = json!({"label":"Draft", "text":"Body"});
    body["words"]["transient_preview"] = json!({"label":{"code":"draft"}});
    assert!(ConsentRequest::decode_filing(body.clone()).is_ok());
    body["words"]["preview_notes"] = json!(["as_written"]);
    refused(
        body,
        "words.preview_notes[0] is invalid",
        "envelope_invalid",
    );
}

#[test]
fn words_have_an_upper_size() {
    let part = json!({"written": "é".repeat(400)});
    let inner = json!({"join":"lines", "of": vec![part; 32]});
    // About 800 KiB in one text that keeps all other bounds.
    let mut body = card();
    body["words"]["prompt"] = json!({"join":"paragraphs", "of": vec![inner; 32]});
    let refusal = ConsentRequest::decode(body).unwrap_err();
    assert_eq!(refusal.message, "words exceeds 262144 bytes");
}

#[test]
fn a_served_card_with_a_text_that_has_no_words_gets_none() {
    let filed = ConsentRequest::decode(card()).unwrap();
    let words = filed.words.clone().unwrap();
    let mut served = serde_json::to_value(&filed).unwrap();
    words::project(&mut served, &words, |_| false);
    assert_eq!(served["words"], words);
    // A member that Approvals adds later must not leave an app with half a translation.
    served["facts"] =
        json!([{"label": "Page", "value": "Home"}, {"label": "Added", "value": "Here"}]);
    words::project(&mut served, &words, |_| false);
    assert!(served.get("words").is_none());
}

fn permission() -> Value {
    json!({"kind":"tool_permission","call_key":"sample","tool":"read","operation":"read",
        "paths":["/example/plan.md"],"pattern":"/example/plan.md","reason":"Review the plan.",
        "args_hash":"example"})
}

#[test]
fn permission_words_require_exactly_the_nonempty_filed_texts() {
    let mut body = permission();
    for (words, field) in [
        (json!({}), "reason"),
        (
            json!({"reason":"as_written","no_answer":"as_written"}),
            "no_answer",
        ),
        (json!({"reason":"as_written","steps":"as_written"}), "steps"),
    ] {
        body["words"] = words;
        let refusal = AccessRequest::decode(body.clone()).unwrap_err();
        assert_eq!(refusal.code, "elicitation_invalid_request");
        assert_eq!(refusal.reason, Some("words_incomplete"));
        assert!(
            refusal.message.starts_with(&format!("words.{field}")),
            "{refusal}"
        );
    }
    body["no_answer"] = json!("Skip the plan.");
    body["words"] = json!({"reason":"as_written"});
    assert_eq!(
        AccessRequest::decode(body).unwrap_err().reason,
        Some("words_incomplete")
    );
}

#[test]
fn permission_words_validate_and_clean_joins_as_other_filings_do() {
    let mut body = permission();
    body["words"]["reason"] = json!({"join":"sentences","of":[
        {"code":"review","values":{"item":"pl\u{202e}an"}}, {"written":"As fil\u{200b}ed."}
    ]});
    let request = AccessRequest::decode(body.clone()).unwrap();
    let words = request.words().unwrap();
    assert_eq!(words["reason"]["of"][0]["values"]["item"], "pl�an");
    assert!(words["reason"]["of"][0].get("module").is_none());
    assert_eq!(words["reason"]["of"][1]["written"], "As fil�ed.");
    body["words"]["reason"]["of"][0]["values"]["item"] = json!("a".repeat(401));
    assert_eq!(
        AccessRequest::decode(body).unwrap_err().reason,
        Some("envelope_invalid")
    );
}
