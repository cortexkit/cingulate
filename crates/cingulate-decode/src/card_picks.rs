use std::collections::HashSet;

use serde_json::{Map, Value};

use crate::Refusal;

const MAX_BYTES: usize = 262_144;
const MAX_SECTIONS: usize = 16;
const MAX_OPTIONS: usize = 500;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum InvalidPicks {
    TooLarge,
    Field(&'static str),
    ItemNoun(usize),
}

/// Checked on the raw filing, because the dedicated kinds replace its options.
fn validate_option_presence(body: &Value) -> Result<(), Refusal> {
    for option in body
        .get("options")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(required) = option.get("require_presence") else {
            continue;
        };
        if required != &Value::Bool(true) {
            return Err(Refusal::invalid(
                "options[].require_presence must be true or omitted",
            ));
        }
        if body.get("kind").and_then(Value::as_str) != Some("consent") {
            return Err(Refusal::invalid(
                "options[].require_presence requires consent kind",
            ));
        }
        if option.get("effect").and_then(Value::as_str) != Some("grant") {
            return Err(Refusal::invalid(
                "options[].require_presence requires effect grant",
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_fields(body: &Value) -> Result<(), Refusal> {
    for field in ["require_presence", "everyday"] {
        if body.get(field).is_some_and(|value| !value.is_boolean()) {
            return Err(Refusal::invalid(format!("{field} must be a boolean")));
        }
    }
    validate_option_presence(body)?;
    if body.get("kind").and_then(Value::as_str) != Some("consent") {
        for field in ["card_picks", "picks_digest"] {
            if body.get(field).is_some() {
                return Err(Refusal::invalid(format!("{field} requires consent kind")));
            }
        }
        return Ok(());
    }
    match (body.get("card_picks"), body.get("picks_digest")) {
        (Some(picks), digest) => {
            validate(picks).map_err(|error| match error {
                InvalidPicks::TooLarge => Refusal::new(
                    "elicitation_card_picks_too_large",
                    "card_picks exceeds the section, option or byte limit",
                ),
                InvalidPicks::Field(field) => Refusal::invalid(format!("{field} is invalid")),
                InvalidPicks::ItemNoun(index) => {
                    Refusal::invalid(format!("card_picks.sections[{index}].item_noun is invalid"))
                }
            })?;
            if !digest.is_some_and(valid_digest) {
                return Err(Refusal::invalid(
                    "picks_digest must be a string of 1 to 128 printable ASCII characters",
                ));
            }
        }
        (None, Some(_)) => return Err(Refusal::invalid("picks_digest requires card_picks")),
        (None, None) => {}
    }
    Ok(())
}

pub(crate) fn valid_digest(value: &Value) -> bool {
    value.as_str().is_some_and(|digest| {
        (1..=128).contains(&digest.len())
            && digest.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
    })
}

pub(crate) fn validate(value: &Value) -> Result<(), InvalidPicks> {
    use InvalidPicks::{Field, TooLarge};

    if value.to_string().len() > MAX_BYTES {
        return Err(TooLarge);
    }
    let picks = closed_object(value, &["sections"]).ok_or(Field("card_picks"))?;
    let sections = picks
        .get("sections")
        .and_then(Value::as_array)
        .filter(|sections| !sections.is_empty())
        .ok_or(Field("card_picks.sections"))?;
    if sections.len() > MAX_SECTIONS {
        return Err(TooLarge);
    }
    let mut option_count = 0;
    let mut keys = HashSet::new();
    for (index, section) in sections.iter().enumerate() {
        let (key, options) = validate_section(section, index)?;
        option_count += options.len();
        if option_count > MAX_OPTIONS {
            return Err(TooLarge);
        }
        if !keys.insert(key) {
            return Err(Field("card_picks.sections.key"));
        }
        let mut ids = HashSet::new();
        // The last option of the first layer. Those that lie in it follow it directly,
        // so that an app can draw the list as it runs.
        let mut outer = None;
        for option in options {
            let option = closed_object(
                option,
                &["id", "label", "name", "detail", "in", "stays_out", "more"],
            )
            .ok_or(Field("card_picks.sections.options"))?;
            let id = token(option.get("id")).ok_or(Field("card_picks.sections.options.id"))?;
            if !ids.insert(id) {
                return Err(Field("card_picks.sections.options.id"));
            }
            for (field, required, path) in [
                ("label", true, "card_picks.sections.options.label"),
                ("name", false, "card_picks.sections.options.name"),
                ("detail", false, "card_picks.sections.options.detail"),
            ] {
                if (required || option.contains_key(field)) && !label(option.get(field)) {
                    return Err(Field(path));
                }
            }
            let inner = option.contains_key("in");
            if !inner {
                outer = Some(id);
            } else if outer.is_none() || token(option.get("in")) != outer {
                return Err(Field("card_picks.sections.options.in"));
            }
            if option
                .get("stays_out")
                .is_some_and(|value| !inner || value != &Value::Bool(true))
            {
                return Err(Field("card_picks.sections.options.stays_out"));
            }
            if option
                .get("more")
                .is_some_and(|value| inner || value.as_u64().is_none_or(|more| more == 0))
            {
                return Err(Field("card_picks.sections.options.more"));
            }
        }
    }
    Ok(())
}

fn validate_section(section: &Value, index: usize) -> Result<(&str, &[Value]), InvalidPicks> {
    use InvalidPicks::{Field, ItemNoun, TooLarge};

    let section = closed_object(
        section,
        &[
            "key",
            "kind",
            "label",
            "item_noun",
            "provider_module",
            "reads",
            "min",
            "max",
            "options",
            // The members of `grant` are checked with the other signed permissions.
            "grant",
        ],
    )
    .ok_or(Field("card_picks.sections"))?;
    let key = token(section.get("key")).ok_or(Field("card_picks.sections.key"))?;
    token(section.get("kind")).ok_or(Field("card_picks.sections.kind"))?;
    if !label(section.get("label")) {
        return Err(Field("card_picks.sections.label"));
    }
    if section
        .get("item_noun")
        .is_some_and(|noun| !item_noun(noun))
    {
        return Err(ItemNoun(index));
    }
    for (field, path) in [
        ("provider_module", "card_picks.sections.provider_module"),
        ("reads", "card_picks.sections.reads"),
    ] {
        if section.contains_key(field) && token(section.get(field)).is_none() {
            return Err(Field(path));
        }
    }
    let options = section
        .get("options")
        .and_then(Value::as_array)
        .filter(|options| !options.is_empty())
        .ok_or(Field("card_picks.sections.options"))?;
    if options.len() > MAX_OPTIONS {
        return Err(TooLarge);
    }
    let min = section
        .get("min")
        .and_then(Value::as_u64)
        .ok_or(Field("card_picks.sections.min"))?;
    section
        .get("max")
        .and_then(Value::as_u64)
        .filter(|max| (min..=options.len() as u64).contains(max))
        .ok_or(Field("card_picks.sections.max"))?;
    Ok((key, options))
}

fn closed_object<'a>(value: &'a Value, allowed: &[&str]) -> Option<&'a Map<String, Value>> {
    value
        .as_object()
        .filter(|object| object.keys().all(|key| allowed.contains(&key.as_str())))
}

fn token(value: Option<&Value>) -> Option<&str> {
    value.and_then(Value::as_str).filter(|text| {
        (1..=64).contains(&text.len())
            && text.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'_' | b'-' | b'.')
            })
    })
}

fn label(value: Option<&Value>) -> bool {
    value.and_then(Value::as_str).is_some_and(|text| {
        (1..=200).contains(&text.len())
            && text.trim() == text
            && !text
                .chars()
                .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    })
}

fn item_noun(value: &Value) -> bool {
    value.as_str().is_some_and(|text| {
        (1..=40).contains(&text.len())
            && text.split(' ').all(|word| {
                !word.is_empty()
                    && !matches!(word, "a" | "an" | "the")
                    && word.bytes().all(|byte| byte.is_ascii_lowercase())
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn section(key: &str, count: usize) -> Value {
        let options: Vec<_> = (0..count)
            .map(|index| json!({"id": index.to_string(), "label": "Calendar"}))
            .collect();
        json!({"key": key, "kind": "calendars", "label": "Calendars", "min": 0, "max": 1,
               "provider_module": "calendars", "reads": "events.read", "options": options})
    }

    #[test]
    fn section_and_total_option_boundaries() {
        let mut sections: Vec<_> = (0..16).map(|i| section(&i.to_string(), 1)).collect();
        assert_eq!(validate(&json!({"sections": sections})), Ok(()));
        sections.push(section("16", 1));
        assert_eq!(
            validate(&json!({"sections": sections})),
            Err(InvalidPicks::TooLarge)
        );

        for (total, expected) in [(500, Ok(())), (501, Err(InvalidPicks::TooLarge))] {
            assert_eq!(
                validate(&json!({"sections": [section("first", total)]})),
                expected
            );
            assert_eq!(
                validate(
                    &json!({"sections": [section("first", 300), section("second", total - 300)]})
                ),
                expected
            );
        }
    }

    #[test]
    fn serialized_byte_boundary_runs_before_shape_validation() {
        // The label, id and count limits together keep even maximally escaped valid picks
        // below the byte cap. Use an invalid label to reach the independent size limit.
        let mut picks = json!({"sections": [section("first", 1)]});
        picks["sections"][0]["label"] = json!("");
        let fill = MAX_BYTES - picks.to_string().len();
        picks["sections"][0]["label"] = json!("a".repeat(fill));
        assert_eq!(picks.to_string().len(), 262_144);
        assert_eq!(
            validate(&picks),
            Err(InvalidPicks::Field("card_picks.sections.label"))
        );
        picks["sections"][0]["label"] = json!("a".repeat(fill + 1));
        assert_eq!(picks.to_string().len(), 262_145);
        assert_eq!(validate(&picks), Err(InvalidPicks::TooLarge));
    }

    #[test]
    fn label_length_is_counted_in_bytes_for_sections_and_options() {
        for (pointer, path) in [
            ("/sections/0/label", "card_picks.sections.label"),
            (
                "/sections/0/options/0/label",
                "card_picks.sections.options.label",
            ),
        ] {
            let mut picks = json!({"sections": [section("first", 1)]});
            *picks.pointer_mut(pointer).unwrap() = json!("é".repeat(100));
            assert_eq!(validate(&picks), Ok(()));
            *picks.pointer_mut(pointer).unwrap() = json!(format!("{}a", "é".repeat(100)));
            assert_eq!(validate(&picks), Err(InvalidPicks::Field(path)));
        }
    }

    #[test]
    fn section_tokens_and_option_ids_use_the_same_closed_grammar() {
        for (pointer, path) in [
            ("/sections/0/key", "card_picks.sections.key"),
            ("/sections/0/kind", "card_picks.sections.kind"),
            (
                "/sections/0/provider_module",
                "card_picks.sections.provider_module",
            ),
            ("/sections/0/reads", "card_picks.sections.reads"),
            ("/sections/0/options/0/id", "card_picks.sections.options.id"),
        ] {
            let mut picks = json!({"sections": [section("first", 1)]});
            *picks.pointer_mut(pointer).unwrap() = json!(format!("{}0_.-", "a".repeat(60)));
            assert_eq!(validate(&picks), Ok(()));
            for bad in [
                json!(""),
                json!("Upper"),
                json!("é"),
                json!("a/b"),
                json!("a "),
                json!("a".repeat(65)),
                Value::Null,
                json!(1),
            ] {
                *picks.pointer_mut(pointer).unwrap() = bad;
                assert_eq!(validate(&picks), Err(InvalidPicks::Field(path)));
            }
        }
    }

    #[test]
    fn required_shapes_uniqueness_and_ranges() {
        let base = json!({"sections": [section("first", 1)]});
        for (pointer, bad, path) in [
            ("", json!([]), "card_picks"),
            (
                "",
                json!({"sections": [section("first", 1)], "extra": true}),
                "card_picks",
            ),
            ("/sections", json!([]), "card_picks.sections"),
            (
                "/sections",
                json!([section("first", 1), section("first", 1)]),
                "card_picks.sections.key",
            ),
            ("/sections/0", json!({"extra": true}), "card_picks.sections"),
            ("/sections/0/min", json!(-1), "card_picks.sections.min"),
            ("/sections/0/min", json!(0.0), "card_picks.sections.min"),
            ("/sections/0/min", json!(2), "card_picks.sections.max"),
            ("/sections/0/max", json!(2), "card_picks.sections.max"),
            (
                "/sections/0/options",
                json!([]),
                "card_picks.sections.options",
            ),
            (
                "/sections/0/options/0",
                json!({"id": "0", "label": "Calendar", "extra": true}),
                "card_picks.sections.options",
            ),
            (
                "/sections/0/options",
                json!([{"id": "0", "label": "One"}, {"id": "0", "label": "Two"}]),
                "card_picks.sections.options.id",
            ),
        ] {
            let mut picks = base.clone();
            *picks.pointer_mut(pointer).unwrap() = bad;
            assert_eq!(validate(&picks), Err(InvalidPicks::Field(path)));
        }
        for bad in [
            "",
            " leading",
            "trailing ",
            "line\nbreak",
            "tab\tinside",
            "x\u{7f}y",
            "x\u{2028}y",
        ] {
            let mut picks = base.clone();
            picks["sections"][0]["label"] = json!(bad);
            assert_eq!(
                validate(&picks),
                Err(InvalidPicks::Field("card_picks.sections.label"))
            );
        }
    }

    #[test]
    fn an_option_in_another_follows_it_directly_and_goes_one_level_deep() {
        let picks = |options: Value| {
            let mut section = section("mail", 1);
            section["options"] = options;
            json!({"sections": [section]})
        };
        let option = |id: &str, more: Value| {
            let mut option = json!({"id": id, "label": "Mail"});
            let members = more.as_object().unwrap().clone();
            option.as_object_mut().unwrap().extend(members);
            option
        };
        let account = |id| {
            let more = json!({"name": "iCloud", "detail": "ada@example.com", "more": 1});
            option(id, more)
        };
        let inside = |id| option(id, json!({"in": "a", "name": "Inbox"}));
        let junk = option("a2", json!({"in": "a", "stays_out": true}));
        assert_eq!(
            validate(&picks(json!([
                account("a"),
                inside("a1"),
                junk,
                account("b"),
                option("c", json!({}))
            ]))),
            Ok(())
        );
        const IN: &str = "card_picks.sections.options.in";
        const STAYS_OUT: &str = "card_picks.sections.options.stays_out";
        const MORE: &str = "card_picks.sections.options.more";
        for (options, path) in [
            (json!([inside("a1"), account("a")]), IN),
            (json!([account("a"), account("b"), inside("a1")]), IN),
            (
                json!([account("a"), inside("a1"), option("x", json!({"in": "a1"}))]),
                IN,
            ),
            (json!([option("a", json!({"in": "a"}))]), IN),
            (json!([account("a"), option("a1", json!({"in": null}))]), IN),
            (json!([option("a", json!({"stays_out": true}))]), STAYS_OUT),
            (
                json!([
                    account("a"),
                    option("a1", json!({"in": "a", "stays_out": false}))
                ]),
                STAYS_OUT,
            ),
            (json!([option("a", json!({"more": 0}))]), MORE),
            (json!([option("a", json!({"more": 1.0}))]), MORE),
            (
                json!([account("a"), option("a1", json!({"in": "a", "more": 1}))]),
                MORE,
            ),
            (
                json!([option("a", json!({"name": "two\nlines"}))]),
                "card_picks.sections.options.name",
            ),
            (
                json!([option("a", json!({"detail": null}))]),
                "card_picks.sections.options.detail",
            ),
        ] {
            assert_eq!(
                validate(&picks(options.clone())),
                Err(InvalidPicks::Field(path)),
                "{options}"
            );
        }
    }

    #[test]
    fn digest_is_opaque_printable_ascii() {
        for valid in [
            json!(" "),
            json!(" ~Not normalized~ "),
            json!("~".repeat(128)),
        ] {
            assert!(valid_digest(&valid));
        }
        for bad in [
            json!(""),
            json!("~".repeat(129)),
            json!("\u{7f}"),
            json!("a\nb"),
            json!("é"),
            Value::Null,
            json!(1),
        ] {
            assert!(!valid_digest(&bad));
        }
    }
}
