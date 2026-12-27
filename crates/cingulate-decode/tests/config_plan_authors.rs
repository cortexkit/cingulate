use cingulate_decode::ConsentRequest;
use serde_json::{json, Value};

fn filing() -> Value {
    let change = json!({"module_id":"example-tools","path":"/wait","old":1800,"new":8100,
        "old_source":"default","new_source":"user","apply":"live"});
    let mut scoped = change.clone();
    scoped["project_id"] = json!("garden");
    let mut unlisted = change.clone();
    unlisted["path"] = json!("/show_labels");
    json!({"kind":"config_plan","binding":{},"config_plan":{
        "plan_digest":"digest","base_revision":"42","changes":[change, scoped, unlisted],
        "apply":{"operation":"change","rollback_to":null,"modules":[],"review":null},
    },"changed_by":[
        {"module_id":"example-tools","path":"/wait","project_id":"garden","authors":[
            {"agent_id":"agent_0123456789abcdef","by":"command","worker":true,"description":"Wait for the build"},
            {"by":"future_word"}
        ],"others":true},
        {"module_id":"example-tools","path":"/wait","others":true}
    ],"answer_words":{"approve":"Use the new settings","decline":"Keep the approved ones",
        "note":"The file stays as it is if you keep the approved settings."}})
}

fn refused(body: Value, message: &str) {
    let error = ConsentRequest::decode(body).expect_err(message);
    assert_eq!(error.code, "elicitation_invalid_request");
    assert_eq!(error.message, message);
}

#[test]
fn authors_can_be_sparse_and_out_of_plan_order() {
    let filing = filing();
    let request = serde_json::to_value(ConsentRequest::decode(filing.clone()).unwrap()).unwrap();
    assert_eq!(request["changed_by"], filing["changed_by"]);
    assert_eq!(request["answer_words"], filing["answer_words"]);
}

#[test]
fn an_author_row_must_name_a_change_in_the_plan() {
    for (field, invalid) in [
        ("module_id", "not-the-module"),
        ("path", "/not-changed"),
        ("project_id", "elsewhere"),
    ] {
        let mut filing = filing();
        filing["changed_by"][0][field] = json!(invalid);
        refused(
            filing,
            "changed_by[0] must name a change in config_plan.changes",
        );
    }
}

#[test]
fn an_author_row_cannot_name_the_same_change_twice() {
    let mut filing = filing();
    filing["changed_by"][1]["project_id"] = json!("garden");
    refused(filing, "changed_by[1] names a change already in changed_by");
}

#[test]
fn author_rows_and_answer_words_are_refused_on_another_kind() {
    let config = filing();
    let consent: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/elicitation-request-v1/valid/app-grant-once.json"
    ))
    .unwrap();
    ConsentRequest::decode(consent.clone()).unwrap();
    for field in ["changed_by", "answer_words"] {
        for value in [config[field].clone(), Value::Null] {
            let mut filing = consent.clone();
            filing[field] = value;
            refused(
                filing,
                &format!("{field} is only valid for config_plan cards"),
            );
        }
    }
}

#[test]
fn author_and_answer_word_members_have_closed_shapes() {
    let full = filing();
    for member in ["changed_by", "answer_words"] {
        let mut filing = full.clone();
        filing.as_object_mut().unwrap().remove(member);
        let stored = serde_json::to_value(ConsentRequest::decode(filing).unwrap()).unwrap();
        assert!(stored.get(member).is_none());
        let mut filing = full.clone();
        filing[member] = Value::Null;
        assert!(ConsentRequest::decode(filing).is_err());
    }
    for (pointer, member, value) in [
        ("/changed_by/0", "other", json!(true)),
        (
            "/changed_by/0",
            "authors",
            json!([["agent_0123456789abcdef", "tool"]]),
        ),
        ("/changed_by/0", "project_id", Value::Null),
        ("/changed_by/0", "others", json!(false)),
        ("/changed_by/0", "authors", json!([])),
        (
            "/changed_by/0",
            "authors",
            json!(vec![json!({"by":"tool"}); 5]),
        ),
        ("/changed_by/0/authors/0", "other", json!(true)),
        ("/changed_by/0/authors/0", "agent_id", json!("not an id")),
        (
            "/changed_by/0/authors/0",
            "agent_id",
            json!("a".repeat(129)),
        ),
        ("/changed_by/0/authors/0", "worker", json!(false)),
        ("/changed_by/0/authors/0", "worker", Value::Null),
        ("/changed_by/0/authors/0", "by", json!("Tool")),
        ("/changed_by/0/authors/0", "by", json!("a".repeat(33))),
        (
            "/changed_by/0/authors/0",
            "description",
            json!("é".repeat(201)),
        ),
        ("/answer_words", "other", json!(true)),
        ("/answer_words", "approve", json!("a".repeat(41))),
        ("/answer_words", "decline", json!("")),
        ("/answer_words", "note", json!("a\u{2028}b")),
        ("/answer_words", "note", json!("a".repeat(241))),
    ] {
        let mut filing = full.clone();
        filing.pointer_mut(pointer).unwrap()[member] = value;
        assert!(
            ConsentRequest::decode(filing).is_err(),
            "{pointer}/{member}"
        );
    }
    for (pointer, member) in [("/changed_by/1", "others"), ("/answer_words", "note")] {
        let mut filing = full.clone();
        filing
            .pointer_mut(pointer)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove(member);
        assert!(
            ConsentRequest::decode(filing).is_err(),
            "missing {pointer}/{member}"
        );
    }
}

#[test]
fn a_decline_code_is_optional_and_open_to_new_words() {
    let mut plain = filing();
    plain.as_object_mut().unwrap().remove("answer_words");
    let request = serde_json::to_value(ConsentRequest::decode(plain.clone()).unwrap()).unwrap();
    assert!(request.get("decline_does").is_none());

    for code in [
        "leaves_the_file".to_owned(),
        "restores_the_file".to_owned(),
        "a".to_owned(),
        format!("a1_{}", "z".repeat(29)),
    ] {
        let mut filing = plain.clone();
        filing["decline_does"] = json!(code);
        let request = serde_json::to_value(ConsentRequest::decode(filing).unwrap()).unwrap();
        assert_eq!(request["decline_does"], code);
        assert!(request.get("answer_words").is_none());
    }
}

#[test]
fn an_invalid_decline_code_is_refused() {
    for value in [
        Value::Null,
        json!(2),
        json!({"code":"leaves_the_file"}),
        json!(""),
        json!("a".repeat(33)),
        json!("1leaves_the_file"),
        json!("_leaves_the_file"),
        json!("lEaves_the_file"),
        json!("leaves-the_file"),
        json!("leaves_the_file "),
        json!("léaves_the_file"),
    ] {
        let mut filing = filing();
        filing["decline_does"] = value;
        refused(
            filing,
            "decline_does must be 1 to 32 lowercase letters, digits or _, starting with a letter",
        );
    }
}

#[test]
fn a_decline_code_is_refused_on_another_kind() {
    let mut filing: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/elicitation-request-v1/valid/app-grant-once.json"
    ))
    .unwrap();
    ConsentRequest::decode(filing.clone()).unwrap();
    filing["decline_does"] = json!("leaves_the_file");
    refused(filing, "decline_does is only valid for config_plan cards");
}
