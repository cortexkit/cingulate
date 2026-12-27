use cortexkit_causes::{Phrase, Value, MAX_VALUE_TEXT_CHARS};

use crate::{
    causes::OWNER,
    decode::clean_char,
    deny::row_names,
    lines::{built_in_browser, lowercase_first, refusal_fits},
    place::{parse, Place},
    DenyHolder, DenyPayload, DenyRow, Names, ResourceKind,
};

/// Gives the facts behind each [`crate::render_deny`] row's `line`, in payload
/// order. The phrase has module `cingulate-grant`; its codes and values are
/// listed in [`crate::CAUSES_JSON`].
///
/// Show the English `line` for `None`: the sentence was shortened, it names
/// several actions, or a name is empty, longer than 400 characters or has a
/// character that `line` doesn't show as it is.
///
/// ```
/// use cingulate_grant::{deny_words, render_deny, DenyPayload, Names};
/// use cortexkit_causes::Phrase;
///
/// fn rows_for_display(
///     payload: &DenyPayload,
///     names: &Names,
///     translate: impl Fn(&Phrase) -> Option<String>,
/// ) -> Vec<String> {
///     render_deny(payload, names)
///         .rows.into_iter().zip(deny_words(payload, names))
///         .map(|(row, phrase)| phrase.as_ref().and_then(&translate).unwrap_or(row.line))
///         .collect()
/// }
/// ```
pub fn deny_words(payload: &DenyPayload, names: &Names) -> Vec<Option<Phrase>> {
    payload
        .rows()
        .iter()
        .map(|row| row_words(row, names))
        .collect()
}

fn row_words(row: &DenyRow, names: &Names) -> Option<Phrase> {
    use ResourceKind::{Email, Website};

    let what = match row.actions() {
        None => None,
        Some([action]) => Some(lowercase_first(&action.label)),
        Some(_) => return None,
    };
    let resource = row.resource();
    let (code, subject_required) = match (what.is_some(), resource.map(|res| res.kind)) {
        (false, Some(Email)) => ("may_not_email", false),
        (false, Some(Website)) => ("may_not_open", false),
        (false, Some(_)) => ("may_not_use_on", true),
        (false, None) => ("may_not_use", true),
        (true, Some(Email)) => ("may_not_do_to", false),
        (true, Some(Website)) => ("may_not_do_at", false),
        (true, Some(_)) => ("may_not_do_on", false),
        (true, None) => ("may_not_do", false),
    };
    let mut phrase = Phrase::new(code).with_module(OWNER);
    let (holder, subject) = row_names(row, names);
    let who = match row.holder() {
        DenyHolder::EveryAgent => "every_fonso",
        DenyHolder::Project { .. } => {
            phrase = phrase.with_value("project", display_name(&holder.name)?);
            "project"
        }
        DenyHolder::Agent { .. } => {
            phrase = phrase.with_value(
                "fonso",
                Value::thing_named(value_text(&holder.id)?, value_text(&holder.name)?),
            );
            "fonso"
        }
    };
    phrase = phrase.with_value("holder", Value::choice(who));

    if let Some(what) = what {
        phrase = phrase.with_value("what", display_name(&what)?);
    }
    if subject_required || !built_in_browser(row.subject().kind, &row.subject().id) {
        phrase = phrase.with_value("subject", display_name(&subject.name)?);
    }
    phrase = match resource.and_then(|resource| parse(resource.kind, &resource.key)) {
        Some(Place::Address(address)) => phrase
            .with_value("to", Value::choice("address"))
            .with_value("address", display_name(address)?),
        Some(Place::EmailDomain(domain)) => phrase
            .with_value("to", Value::choice("domain"))
            .with_value("domain", display_name(domain)?),
        Some(Place::Anyone) => phrase.with_value("to", Value::choice("anyone")),
        Some(Place::Site { host, .. }) => phrase
            .with_value("site", Value::choice("host"))
            .with_value("host", display_name(host)?),
        Some(Place::WebsiteDomain(domain)) => phrase
            .with_value("site", Value::choice("domain"))
            .with_value("domain", display_name(domain)?),
        Some(Place::Public) => phrase.with_value("site", Value::choice("public")),
        None => match resource {
            Some(resource) => phrase.with_value("resource", display_name(&resource.label)?),
            None => phrase,
        },
    };
    refusal_fits(row, &holder, &subject).then_some(phrase)
}

fn display_name(text: &str) -> Option<Value> {
    Some(Value::name(value_text(text)?))
}

fn value_text(text: &str) -> Option<&str> {
    // The English replaces control characters and those that turn the direction of
    // text. A value has to be what the person can read, so such a name stays English.
    (!text.is_empty()
        && text.chars().count() <= MAX_VALUE_TEXT_CHARS
        && text.chars().all(clean_char))
    .then_some(text)
}

#[cfg(test)]
mod tests {
    use super::value_text;

    #[test]
    fn value_length_is_checked_in_characters_before_english_shortening() {
        let fits = "é".repeat(400);
        let too_long = "é".repeat(401);
        assert_eq!(value_text(&fits), Some(fits.as_str()));
        assert_eq!(value_text(&too_long), None);
    }
}
