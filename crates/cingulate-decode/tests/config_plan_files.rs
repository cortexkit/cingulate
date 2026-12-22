use cingulate_decode::ConsentRequest;
use serde_json::{json, Value};

/// A plan whose only content is one settings file, so every test below also
/// shows that `files` alone is enough to be a plan.
fn body() -> Value {
    json!({"kind":"config_plan","expires_in_ms":300000,"binding":{},"config_plan":{
        "plan_digest":"digest","base_revision":"42","changes":[],
        "apply":{"operation":"change","rollback_to":null,"modules":[],"review":null},
        "files":[row()]
    }})
}

fn row() -> Value {
    json!({"module_id":"module","operation":"write","scope":"project","scope_id":"project",
        "folder":"/home/example/repos/project","file":".cortexkit/module.jsonc"})
}

fn unreadable() -> Value {
    json!({"module_id":"module","message":"line 3: expected a comma","path":"/etc/example.jsonc"})
}

fn with(member: &str, value: Value) -> Value {
    let mut b = body();
    b["config_plan"][member] = value;
    b
}

fn accepted(b: Value) {
    let request = ConsentRequest::decode(b.clone()).unwrap_or_else(|error| panic!("{error}: {b}"));
    assert_eq!(
        serde_json::to_value(request).unwrap()["config_plan"],
        b["config_plan"]
    );
}

fn refused(b: Value, message: &str) {
    let error = ConsentRequest::decode(b).unwrap_err();
    assert_eq!(error.code, "elicitation_invalid_request");
    assert_eq!(error.message, message);
}

#[test]
fn files_and_unreadable_settings_are_plans_but_a_safety_level_alone_is_not() {
    accepted(body());
    let mut b = with("replaces_unreadable_settings", unreadable());
    b["config_plan"].as_object_mut().unwrap().remove("files");
    accepted(b);
    let mut b = with("safety_level", json!({"old":"balanced","new":"locked"}));
    accepted(b.clone());
    b["config_plan"].as_object_mut().unwrap().remove("files");
    refused(
        b,
        "config_plan must contain at least one row across changes, policy_changes and launch_manifests",
    );
}

#[test]
fn files_rows_are_closed_and_every_member_is_required() {
    for operation in ["write", "adopt", "removed"] {
        for scope in ["project", "workspace"] {
            let mut b = body();
            b["config_plan"]["files"][0]["operation"] = json!(operation);
            b["config_plan"]["files"][0]["scope"] = json!(scope);
            accepted(b);
        }
    }
    for field in ["operation", "scope"] {
        let message = format!("config_plan.files.{field} has invalid fields");
        for value in [Value::Null, json!("future"), json!("Write"), json!(1)] {
            let mut b = body();
            b["config_plan"]["files"][0][field] = value;
            refused(b, &message);
        }
        let mut b = body();
        b["config_plan"]["files"][0]
            .as_object_mut()
            .unwrap()
            .remove(field);
        refused(b, &message);
    }
    for field in ["module_id", "scope_id", "folder", "file"] {
        let message = format!("config_plan.files.{field} must be a string");
        for value in [Value::Null, json!(1), json!({})] {
            let mut b = body();
            b["config_plan"]["files"][0][field] = value;
            refused(b, &message);
        }
        let mut b = body();
        b["config_plan"]["files"][0]
            .as_object_mut()
            .unwrap()
            .remove(field);
        refused(b, &message);
    }
    let mut b = body();
    b["config_plan"]["files"][0]["unexpected"] = json!(true);
    refused(b, "config_plan.files has invalid fields");
    for value in [Value::Null, json!({}), json!("x")] {
        refused(with("files", value), "config_plan.files must be an array");
    }
}

#[test]
fn files_row_count_and_byte_bounds() {
    let rows = |count: usize| {
        (0..count)
            .map(|i| {
                let mut row = row();
                row["scope_id"] = json!(format!("project-{i}"));
                row
            })
            .collect::<Vec<_>>()
    };
    accepted(with("files", json!(rows(64))));
    for count in [0, 65] {
        refused(
            with("files", json!(rows(count))),
            "config_plan.files must contain 1..=64 rows",
        );
    }
    // The bounds count UTF-8 bytes, not characters.
    for (field, max) in [
        ("module_id", 128),
        ("scope_id", 128),
        ("folder", 1024),
        ("file", 1024),
    ] {
        for text in ["é".repeat(max / 2), "x".repeat(max), "x".into()] {
            let mut b = body();
            b["config_plan"]["files"][0][field] = json!(text);
            accepted(b);
        }
        for text in [
            "é".repeat(max / 2) + "x",
            "x".repeat(max + 1),
            String::new(),
        ] {
            let mut b = body();
            b["config_plan"]["files"][0][field] = json!(text);
            refused(
                b,
                &format!("config_plan.files.{field} must be 1..={max} UTF-8 bytes"),
            );
        }
    }
}

#[test]
fn files_are_unique_by_module_scope_and_file() {
    for (field, value) in [
        ("module_id", "other"),
        ("scope", "workspace"),
        ("scope_id", "other"),
        ("file", "other.jsonc"),
    ] {
        let mut second = row();
        second[field] = json!(value);
        accepted(with("files", json!([row(), second])));
    }
    for (field, value) in [("operation", "adopt"), ("folder", "/other")] {
        let mut second = row();
        second[field] = json!(value);
        refused(
            with("files", json!([row(), second])),
            "config_plan.files must be unique by module_id, scope, scope_id and file",
        );
    }
}

#[test]
fn a_file_stays_inside_its_folder() {
    for file in ["a.jsonc", "a/b/c.jsonc", r"a\b.jsonc", "..a/.b/c..", "ab:c"] {
        let mut b = body();
        b["config_plan"]["files"][0]["file"] = json!(file);
        accepted(b);
    }
    for file in [
        "/a",
        r"\a",
        r"\\server\share",
        "C:/a",
        r"c:\a",
        "C:a",
        "a//b",
        r"a\\b",
        "a/",
        r"a\",
        ".",
        "./a",
        "a/./b",
        r"a\.\b",
        "..",
        "../a",
        "a/../b",
        r"a\..\b",
        r"a/..\b",
        "a/..",
    ] {
        let mut b = body();
        b["config_plan"]["files"][0]["file"] = json!(file);
        refused(
            b,
            "config_plan.files.file must be relative to folder, without empty, . or .. segments",
        );
    }
}

#[test]
fn text_that_a_person_reads_has_no_hidden_characters() {
    for (pointer, field) in [
        ("/config_plan/files/0/folder", "files.folder"),
        ("/config_plan/files/0/file", "files.file"),
        (
            "/config_plan/replaces_unreadable_settings/message",
            "replaces_unreadable_settings.message",
        ),
        (
            "/config_plan/replaces_unreadable_settings/path",
            "replaces_unreadable_settings.path",
        ),
    ] {
        let original = with("replaces_unreadable_settings", unreadable());
        let mut b = original.clone();
        *b.pointer_mut(pointer).unwrap() = json!("Ünïcode name 設定");
        accepted(b);
        for hidden in [
            '\0', '\t', '\n', '\r', '\u{7f}', '\u{85}', '\u{ad}', '\u{61c}', '\u{200b}',
            '\u{200d}', '\u{200e}', '\u{2028}', '\u{2029}', '\u{202e}', '\u{2060}', '\u{2066}',
            '\u{feff}',
        ] {
            let mut b = original.clone();
            *b.pointer_mut(pointer).unwrap() = json!(format!("a{hidden}b"));
            refused(
                b,
                &format!("config_plan.{field} must be one line without control or invisible formatting characters"),
            );
        }
    }
}

#[test]
fn safety_level_names_the_old_and_the_new_level() {
    let levels = ["open", "balanced", "careful", "locked"];
    for new in levels {
        for old in levels {
            accepted(with("safety_level", json!({"old":old,"new":new})));
        }
        for old in [json!("custom"), Value::Null] {
            accepted(with("safety_level", json!({"old":old,"new":new})));
        }
    }
    for value in [Value::Null, json!("locked"), json!([])] {
        refused(
            with("safety_level", value),
            "config_plan.safety_level must be an object",
        );
    }
    for old in [json!("Locked"), json!("future"), json!(3), json!({})] {
        refused(
            with("safety_level", json!({"old":old,"new":"locked"})),
            "config_plan.safety_level.old has invalid fields",
        );
    }
    for new in [
        json!("custom"),
        Value::Null,
        json!("Locked"),
        json!("future"),
        json!(3),
    ] {
        refused(
            with("safety_level", json!({"old":"balanced","new":new})),
            "config_plan.safety_level.new has invalid fields",
        );
    }
    refused(
        with("safety_level", json!({"new":"locked"})),
        "config_plan.safety_level.old is required",
    );
    refused(
        with("safety_level", json!({"old":null})),
        "config_plan.safety_level.new has invalid fields",
    );
    refused(
        with(
            "safety_level",
            json!({"old":null,"new":"locked","reason":"x"}),
        ),
        "config_plan.safety_level has invalid fields",
    );
}

#[test]
fn replaced_settings_shape_and_bounds() {
    let member = "replaces_unreadable_settings";
    let mut b = with(member, unreadable());
    b["config_plan"][member]
        .as_object_mut()
        .unwrap()
        .remove("path");
    accepted(b);
    for value in [Value::Null, json!([]), json!("x")] {
        refused(
            with(member, value),
            "config_plan.replaces_unreadable_settings must be an object",
        );
    }
    let mut b = with(member, unreadable());
    b["config_plan"][member]["unexpected"] = json!(true);
    refused(
        b,
        "config_plan.replaces_unreadable_settings has invalid fields",
    );
    for (field, max) in [("module_id", 128), ("message", 512), ("path", 1024)] {
        let path = format!("config_plan.replaces_unreadable_settings.{field}");
        for value in [Value::Null, json!(1)] {
            let mut b = with(member, unreadable());
            b["config_plan"][member][field] = value;
            refused(b, &format!("{path} must be a string"));
        }
        if field != "path" {
            let mut b = with(member, unreadable());
            b["config_plan"][member]
                .as_object_mut()
                .unwrap()
                .remove(field);
            refused(b, &format!("{path} must be a string"));
        }
        for text in ["é".repeat(max / 2), "x".repeat(max), "x".into()] {
            let mut b = with(member, unreadable());
            b["config_plan"][member][field] = json!(text);
            accepted(b);
        }
        for text in [
            "é".repeat(max / 2) + "x",
            "x".repeat(max + 1),
            String::new(),
        ] {
            let mut b = with(member, unreadable());
            b["config_plan"][member][field] = json!(text);
            refused(b, &format!("{path} must be 1..={max} UTF-8 bytes"));
        }
    }
}

#[test]
fn a_requester_cannot_set_the_name_that_marks_members_left_out() {
    for value in [Value::Null, json!([]), json!(["files"])] {
        refused(
            with("other_sections", json!({"not_shown":value})),
            "config_plan.other_sections.not_shown is reserved for Approvals",
        );
    }
    accepted(with("other_sections", json!({"future":{"not_shown":true}})));
}
