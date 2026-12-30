//! A reader refuses everything that differs from a statement the vault writes.

mod support;

use cingulate_statements::{Statement, StatementError};
use serde_json::{json, Value};
use support::{canonical, encode, value, ALL};

/// Members that a version may omit, and the one that may be `null`. With them
/// the changed statement is one that the vault also writes.
const ALLOWED: [(&str, &str, &str); 11] = [
    ("AGENT_V1", "/agent_id", "null"),
    ("AGENT_V2", "/agent_id", "null"),
    ("AGENT_V3", "/agent_id", "null"),
    ("AGENT_V4", "/agent_id", "null"),
    ("LOGIN_V4", "/agent_id", "null"),
    ("LOGIN_V4", "/sign_in", "removed"),
    ("LOCAL_V1", "/agent_id", "null"),
    ("LOCAL_V2", "/agent_id", "null"),
    // Version 3 exists for requests from the vault's own computer too.
    ("AGENT_V3", "/asking_member_id", "removed"),
    ("ACCESS_V1", "/computer", "removed"),
    ("ACCESS_V1", "/display_name", "removed"),
];

/// Every object in the statement, as a JSON pointer.
fn objects(value: &Value, at: &str, found: &mut Vec<String>) {
    match value {
        Value::Object(members) => {
            found.push(at.to_owned());
            for (key, member) in members {
                objects(member, &format!("{at}/{key}"), found);
            }
        }
        Value::Array(entries) => {
            for (i, entry) in entries.iter().enumerate() {
                objects(entry, &format!("{at}/{i}"), found);
            }
        }
        _ => {}
    }
}

fn wrong_type(value: &Value) -> Value {
    match value {
        Value::String(_) => json!(7),
        Value::Number(n) => json!(n.to_string()),
        Value::Bool(flag) => json!(!flag),
        Value::Array(entries) => json!({ "0": entries.first() }),
        Value::Object(members) => json!([members.values().next()]),
        _ => unreachable!("statements have no null here"),
    }
}

/// Words of the grammar, which an error may use to explain a rule.
const WORDS: [&str; 5] = ["scope", "version", "enroll", "session", "exact"];

/// The strings that a statement is about.
fn texts(value: &Value, found: &mut Vec<String>) {
    match value {
        Value::String(text) if text.len() > 3 && !WORDS.contains(&&text[..]) => {
            found.push(text.clone());
        }
        Value::Array(entries) => entries.iter().for_each(|entry| texts(entry, found)),
        Value::Object(members) => members.values().for_each(|member| texts(member, found)),
        _ => {}
    }
}

fn check_text(name: &str, error: StatementError, statement: &str) {
    let mut found = vec!["zebra".to_owned()];
    texts(&value(statement), &mut found);
    for shown in [error.to_string(), format!("{error:?}")] {
        for text in &found {
            assert!(!shown.contains(text), "{name}: {shown:?} quotes {text:?}");
        }
    }
}

fn refused(name: &str, change: &str, statement: &str, bytes: &[u8]) -> StatementError {
    let error = Statement::decode_b64url(&encode(bytes))
        .err()
        .unwrap_or_else(|| panic!("{name}: accepted with {change}"));
    assert_eq!(Statement::decode(bytes.to_vec()), Err(error), "{name}");
    check_text(name, error, statement);
    error
}

#[test]
fn every_version_is_read_from_its_canonical_bytes() {
    for (name, statement) in ALL {
        assert_eq!(canonical(&value(statement)), statement.as_bytes(), "{name}");
        let decoded = Statement::decode_b64url(&encode(statement.as_bytes()))
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(decoded.bytes(), statement.as_bytes(), "{name}");
    }
}

#[test]
fn members_are_exactly_those_of_the_version() {
    let mut allowed = Vec::new();
    let mut checked = 0;
    for (name, statement) in ALL {
        let original = value(statement);
        let mut levels = Vec::new();
        objects(&original, "", &mut levels);
        for level in levels {
            let keys: Vec<String> = original
                .pointer(&level)
                .unwrap()
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect();
            let mut changes = Vec::new();
            for key in &keys {
                let at = format!("{level}/{key}");
                for change in ["removed", "null", "wrong type"] {
                    let mut value = original.clone();
                    let object = value.pointer_mut(&level).unwrap().as_object_mut().unwrap();
                    match change {
                        "removed" => drop(object.remove(key)),
                        "null" => object[key] = Value::Null,
                        _ => object[key] = wrong_type(&object[key]),
                    }
                    changes.push((at.clone(), change, value));
                }
            }
            let mut value = original.clone();
            value.pointer_mut(&level).unwrap()["zebra"] = json!("zebra");
            changes.push((format!("{level}/zebra"), "added", value));
            for (at, change, value) in changes {
                checked += 1;
                let bytes = canonical(&value);
                if Statement::decode(bytes.clone()).is_ok() {
                    allowed.push((name, at, change));
                } else {
                    refused(name, &format!("{at} {change}"), statement, &bytes);
                }
            }
        }
    }
    let mut expected: Vec<_> = ALLOWED
        .iter()
        .map(|(name, at, change)| (*name, at.to_string(), *change))
        .collect();
    allowed.sort();
    expected.sort();
    assert_eq!(allowed, expected);
    assert!(checked > 700, "{checked}");
}

/// `run` says what a program gets that reads a saved password. An app shows nothing of
/// it for another request, so there it has to be refused, also where the reader knows it.
#[test]
fn only_a_program_that_reads_a_password_has_a_run() {
    for (name, statement) in ALL {
        for run in [
            json!({"path": "/bin/restic", "sha256": "ab".repeat(32), "args": []}),
            Value::Null,
        ] {
            let mut changed = value(statement);
            changed["run"] = run;
            refused(name, "/run added", statement, &canonical(&changed));
        }
    }
}

/// The same JSON with every object's members in the reverse order.
fn reversed(value: &Value) -> String {
    match value {
        Value::Object(members) => {
            let mut keys: Vec<_> = members.keys().collect();
            keys.sort();
            let members: Vec<_> = keys
                .into_iter()
                .rev()
                .map(|key| format!("{}:{}", json!(key), reversed(&members[key])))
                .collect();
            format!("{{{}}}", members.join(","))
        }
        Value::Array(entries) => {
            let entries: Vec<_> = entries.iter().map(reversed).collect();
            format!("[{}]", entries.join(","))
        }
        other => other.to_string(),
    }
}

#[test]
fn only_the_canonical_spelling_is_read() {
    for (name, statement) in ALL {
        let request_id = value(statement)["request_id"].as_str().unwrap().to_owned();
        let escaped = format!("\\u{:04x}{}", request_id.as_bytes()[0], &request_id[1..]);
        for (change, text) in [
            ("keys in another order", reversed(&value(statement))),
            ("a space", statement.replacen(':', ": ", 1)),
            ("a line feed at the end", format!("{statement}\n")),
            (
                "the same key twice",
                statement.replacen('{', &format!("{{\"v\":{},", value(statement)["v"]), 1),
            ),
            (
                "an escaped character",
                statement.replacen(&request_id, &escaped, 1),
            ),
        ] {
            assert_ne!(text, statement, "{name}: {change}");
            assert_eq!(value(&text), value(statement), "{name}: {change}");
            assert_eq!(
                refused(name, change, statement, text.as_bytes()),
                StatementError::NotCanonical,
                "{name}: {change}"
            );
        }
    }
}

#[test]
fn numbers_are_whole_and_exact_in_every_json_reader() {
    for (name, statement) in ALL {
        let end = if name == "ACCESS_V1" {
            "expires_at_ms"
        } else {
            "request_expires_at_ms"
        };
        let from = format!("\"{end}\":{}", value(statement)[end]);
        for number in ["9007199254740992", "1700000600000.5", "-1"] {
            let text = statement.replacen(&from, &format!("\"{end}\":{number}"), 1);
            assert_ne!(text, statement, "{name}");
            assert_eq!(
                refused(name, number, statement, text.as_bytes()),
                StatementError::Number,
                "{name}: {number}"
            );
        }
    }
    let largest = support::changed(support::AGENT_V1, |statement| {
        statement["request_expires_at_ms"] = json!(9_007_199_254_740_991_u64);
    });
    assert!(Statement::decode_b64url(&largest).is_ok());
}

#[test]
fn base64_is_unpadded_and_url_safe() {
    let encoded = encode(support::AGENT_V1.as_bytes());
    for text in [
        String::new(),
        "not base64".into(),
        format!("{encoded}="),
        format!("{encoded}A"),
        format!(" {encoded}"),
        encode(b"[1,2"),
        encode(b"\xff"),
    ] {
        assert_eq!(
            Statement::decode_b64url(&text),
            Err(StatementError::Encoding),
            "{text}"
        );
    }
    for text in ["null", "[]", "{}", "\"v\"", "{\"v\":1}"] {
        assert_eq!(
            Statement::decode(text.as_bytes().to_vec()),
            Err(StatementError::Members),
            "{text}"
        );
    }
}

#[test]
fn an_unknown_version_has_its_own_error() {
    let deletion = r#"{"member_id":"fed-computer:22222222222222222222222222222222","request_expires_at_ms":1700000600000,"request_id":"01HF7YAT000000000000000001","secret":{"incarnation":"00000000000000000000000000000149","kind":"agent_api_key","name":"key"},"v":"ck-secret-delete-statement/v1"}"#;
    let mut unknown = vec![encode(deletion.as_bytes())];
    for v in [
        "ck-secret-use-statement/v5",
        "ck-secret-use-statement/v04",
        "ck-secret-local-use-statement/v3",
        "ck-secret-flow-statement/v4",
        "ck-secret-flow-credential-statement/v3",
        "ck-secret-flow-connect-statement/v3",
        "ck-vault-access-statement/v2",
        "",
    ] {
        unknown.push(support::changed(support::AGENT_V1, |statement| {
            statement["v"] = json!(v);
        }));
    }
    for encoded in unknown {
        assert_eq!(
            Statement::decode_b64url(&encoded),
            Err(StatementError::UnknownVersion)
        );
    }
}
