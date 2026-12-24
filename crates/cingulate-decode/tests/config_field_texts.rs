use cingulate_decode::ConsentRequest;
use serde_json::{json, Value};

const LISTS: [&str; 2] = ["field_texts", "field_directions"];

/// Two changes that differ only in the project, and rows for both.
fn body() -> Value {
    let change = json!({"module_id":"example-module","path":"/wait","old":1800,"new":8100,
        "old_source":"default","new_source":"user","apply":"live"});
    let mut in_project = change.clone();
    in_project["project_id"] = json!("garden");
    json!({"kind":"config_plan","binding":{},
        "config_plan":{
            "plan_digest":"digest","base_revision":"42","changes":[change, in_project],
            "apply":{"operation":"change","rollback_to":null,"modules":[],"review":null},
        },
        "field_texts":[
            {"module_id":"example-module","module_name":"Example Tools","path":"/wait",
             "title":"Waiting time","from":"30 min","to":"2 h 15 min"},
            {"module_id":"example-module","module_name":"Example Tools","path":"/wait",
             "project_id":"garden","title":"Waiting time","from":"30 min","to":"2 h 15 min"},
        ],
        "field_directions":[
            {"module_id":"example-module","path":"/wait","direction":"loosens"},
            {"module_id":"example-module","path":"/wait","project_id":"garden","direction":"unknown"},
        ],
    })
}

fn decoded(body: Value) -> Value {
    let request =
        ConsentRequest::decode(body.clone()).unwrap_or_else(|error| panic!("{error}: {body}"));
    serde_json::to_value(request).unwrap()
}

fn refused(body: Value, message: &str) {
    let error = ConsentRequest::decode(body.clone()).expect_err(message);
    assert_eq!(error.code, "elicitation_invalid_request", "{body}");
    assert_eq!(error.message, message, "{body}");
}

fn with_text(member: &str, value: &str) -> Value {
    let mut body = body();
    body["field_texts"][1][member] = json!(value);
    body
}

#[test]
fn each_list_is_optional_and_stays_beside_the_plan() {
    let full = body();
    let request = decoded(full.clone());
    for member in ["config_plan", "field_texts", "field_directions"] {
        assert_eq!(request[member], full[member]);
    }
    for (index, list) in LISTS.into_iter().enumerate() {
        let mut one = body();
        one.as_object_mut().unwrap().remove(list);
        let request = decoded(one);
        assert_eq!(request.get(list), None, "not a null");
        let other = LISTS[1 - index];
        assert_eq!(request[other], full[other]);
    }
    for list in LISTS {
        let mut inside = body();
        let rows = inside.as_object_mut().unwrap().remove(list).unwrap();
        inside["config_plan"][list] = rows;
        refused(inside, "config_plan filing has invalid fields");
    }
}

#[test]
fn a_plan_without_changed_settings_takes_only_empty_lists() {
    let mut none = body();
    none["config_plan"]["changes"] = json!([]);
    none["config_plan"]["policy_changes"] = json!([{"kind":"subc_jsonc","old":1,"new":2}]);
    for list in LISTS {
        let mut stray = none.clone();
        stray[LISTS[0]] = json!([]);
        stray[LISTS[1]] = json!([]);
        stray[list] = json!([body()[list][0]]);
        refused(
            stray,
            &format!("{list}[0] has no row in config_plan.changes"),
        );
        none[list] = json!([]);
    }
    let request = decoded(none);
    for list in LISTS {
        assert_eq!(request[list], json!([]));
    }
}

#[test]
fn only_a_settings_card_takes_the_lists() {
    // Also a kind whose own checks would refuse the filing for something else.
    for kind in [
        "consent",
        "flow_install",
        "package",
        "grant",
        "secret_use",
        "sandbox_escape",
    ] {
        for list in LISTS {
            for value in [body()[list].clone(), json!([]), Value::Null] {
                refused(
                    json!({"kind":kind,list:value}),
                    &format!("{list} is only valid for config_plan cards"),
                );
            }
        }
    }
}

/// A text of another change would let the person sign something that they didn't
/// read.
#[test]
fn every_row_belongs_to_the_change_at_its_place() {
    for list in LISTS {
        for (member, value) in [
            ("module_id", json!("other-module")),
            ("path", json!("/threads")),
            ("project_id", json!("orchard")),
        ] {
            let mut other = body();
            other[list][1][member] = value;
            refused(
                other,
                &format!("{list}[1] must have the module_id, path and project_id of config_plan.changes[1]"),
            );
        }
        let mut swapped = body();
        swapped[list].as_array_mut().unwrap().reverse();
        refused(
            swapped,
            &format!(
                "{list}[0] must have the module_id, path and project_id of config_plan.changes[0]"
            ),
        );
        let mut without_project = body();
        without_project[list][1]
            .as_object_mut()
            .unwrap()
            .remove("project_id");
        refused(
            without_project,
            &format!(
                "{list}[1] must have the module_id, path and project_id of config_plan.changes[1]"
            ),
        );
        let mut short = body();
        short[list].as_array_mut().unwrap().pop();
        refused(
            short,
            &format!("{list}[1] is missing: every row of config_plan.changes needs one"),
        );
        let mut long = body();
        let row = long[list][1].clone();
        long[list].as_array_mut().unwrap().push(row);
        refused(
            long,
            &format!("{list}[2] has no row in config_plan.changes"),
        );
    }
}

#[test]
fn rows_are_closed_and_a_null_is_no_list_and_no_member() {
    for (list, members) in [
        (
            LISTS[0],
            &["module_id", "module_name", "path", "title", "from", "to"][..],
        ),
        (LISTS[1], &["module_id", "path", "direction"][..]),
    ] {
        for value in [Value::Null, json!({}), json!("x")] {
            let mut body = body();
            body[list] = value;
            refused(body, &format!("{list} must be an array"));
        }
        let message = format!(
            "{list}[1] must have the strings {} and optionally project_id, and nothing else",
            members.join(", ")
        );
        for member in members {
            for value in [Value::Null, json!(1), json!([])] {
                let mut body = body();
                body[list][1][member] = value;
                refused(body, &message);
            }
            let mut body = body();
            body[list][1].as_object_mut().unwrap().remove(*member);
            refused(body, &message);
        }
        for (member, value) in [("project_id", Value::Null), ("private-word", json!("x"))] {
            let mut body = body();
            body[list][1][member] = value;
            refused(body, &message);
        }
        // The members' values in their order, without the names.
        let values: Vec<_> = members.iter().map(|_| "x").collect();
        for value in [Value::Null, json!("private-word"), json!(values)] {
            let mut body = body();
            body[list][1] = value;
            refused(body, &message);
        }
    }
}

#[test]
fn texts_are_one_line_of_at_most_120_characters() {
    // Characters, not bytes.
    let longest = "é".repeat(120);
    for member in ["module_name", "title", "from", "to"] {
        assert_eq!(
            decoded(with_text(member, &longest))["field_texts"][1][member],
            longest
        );
        let message = if matches!(member, "from" | "to") {
            for value in ["", " "] {
                assert_eq!(
                    decoded(with_text(member, value))["field_texts"][1][member],
                    value
                );
            }
            format!("field_texts[1].{member} must be at most 120 characters, without control characters or line breaks")
        } else {
            format!("field_texts[1].{member} must be 1 to 120 characters, not blank, without control characters or line breaks")
        };
        if matches!(member, "module_name" | "title") {
            for value in ["", " ", "\u{a0}"] {
                refused(with_text(member, value), &message);
            }
        }
        refused(with_text(member, &"é".repeat(121)), &message);
        for hidden in [
            '\n', '\r', '\t', '\0', '\u{7f}', '\u{85}', '\u{2028}', '\u{2029}',
        ] {
            refused(with_text(member, &format!("a{hidden}b")), &message);
        }
    }
}

#[test]
fn hidden_characters_in_the_texts_are_replaced_after_the_checks() {
    // Soft hyphens, whose replacement is longer in bytes. The limit is checked before.
    let filed = format!("{}\u{202e}\u{200b}\u{200f}", "\u{ad}".repeat(117));
    let shown = format!("{}\u{fffd}\u{fffd}\u{200f}", "\u{fffd}".repeat(117));
    for member in ["module_name", "title", "from", "to"] {
        let request = decoded(with_text(member, &filed));
        assert_eq!(request["field_texts"][1][member], shown);
        assert_eq!(request["field_texts"][0], body()["field_texts"][0]);
        assert_eq!(request["config_plan"], body()["config_plan"]);
    }
}

#[test]
fn a_direction_is_one_short_word_of_any_meaning() {
    let with = |word: &str| {
        let mut body = body();
        body["field_directions"][1]["direction"] = json!(word);
        body
    };
    let longest = "a".repeat(32);
    for word in [
        "loosens",
        "tightens",
        "some_later_word",
        "_",
        longest.as_str(),
    ] {
        assert_eq!(
            decoded(with(word))["field_directions"][1]["direction"],
            word
        );
    }
    let too_long = "a".repeat(33);
    for word in [
        "",
        "Loosens",
        "looser than",
        "loosens2",
        "löst",
        "a-b",
        too_long.as_str(),
    ] {
        refused(
            with(word),
            "field_directions[1].direction must be 1 to 32 lowercase letters or _",
        );
    }
}
