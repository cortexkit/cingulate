use cortexkit_causes::Phrase;
use serde_json::{Map, Value};

fn string(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn take(values: &mut Map<String, Value>, key: &str) -> String {
    string(
        &values
            .remove(key)
            .unwrap_or_else(|| panic!("missing {key}")),
    )
    .to_owned()
}

fn recipient(values: &mut Map<String, Value>) -> String {
    match take(values, "to").as_str() {
        "address" => take(values, "address"),
        "domain" => format!("anyone at {}", take(values, "domain")),
        "anyone" => "anyone".into(),
        other => panic!("unexpected recipient choice {other}"),
    }
}

fn website(values: &mut Map<String, Value>) -> String {
    match take(values, "site").as_str() {
        "host" => take(values, "host"),
        "domain" => format!("{} and everything below it", take(values, "domain")),
        "public" => "any public website".into(),
        other => panic!("unexpected website choice {other}"),
    }
}

// Render only the on-the-wire phrase. No payload, name table or card goes in.
pub(crate) fn english(phrase: &Phrase) -> String {
    assert_eq!(phrase.module.as_deref(), Some("cingulate-grant"));
    let mut values = serde_json::to_value(&phrase.values)
        .unwrap()
        .as_object()
        .unwrap()
        .clone();
    let who = match take(&mut values, "holder").as_str() {
        "every_fonso" => "No Fonso may".into(),
        "project" => format!("No Fonso in {} may", take(&mut values, "project")),
        "fonso" => {
            let fonso = values.remove("fonso").unwrap();
            assert!(!string(&fonso["id"]).is_empty());
            format!("{} may not", string(&fonso["name"]))
        }
        other => panic!("unexpected holder choice {other}"),
    };
    let with = |values: &mut Map<String, Value>| {
        values
            .remove("subject")
            .map_or_else(String::new, |subject| format!(" with {}", string(&subject)))
    };
    let body = match phrase.code.as_str() {
        "may_not_use" => format!("use {}", take(&mut values, "subject")),
        "may_not_use_on" => format!(
            "use {} on {}",
            take(&mut values, "subject"),
            take(&mut values, "resource")
        ),
        "may_not_email" => format!("email {}{}", recipient(&mut values), with(&mut values)),
        "may_not_open" => format!("open {}{}", website(&mut values), with(&mut values)),
        "may_not_do" => format!("{}{}", take(&mut values, "what"), with(&mut values)),
        "may_not_do_on" => format!(
            "{}{} on {}",
            take(&mut values, "what"),
            with(&mut values),
            take(&mut values, "resource")
        ),
        "may_not_do_to" => format!(
            "{}{} to {}",
            take(&mut values, "what"),
            with(&mut values),
            recipient(&mut values)
        ),
        "may_not_do_at" => format!(
            "{}{} on {}",
            take(&mut values, "what"),
            with(&mut values),
            website(&mut values)
        ),
        other => panic!("unexpected phrase code {other}"),
    };
    assert!(values.is_empty(), "unused values: {values:?}");
    format!("{who} {body}.")
}
