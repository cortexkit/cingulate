//! The published list of phrases used by [`crate::deny_words`].

use cortexkit_causes::{
    CauseList, StaticCauseList, StaticPhraseDefinition, StaticValueSpec, ValueType,
};

pub(super) const OWNER: &str = "cingulate-grant";
const LIST: StaticCauseList = StaticCauseList::new(OWNER, &[]);

const HOLDER: StaticValueSpec =
    StaticValueSpec::choice("holder", &["every_fonso", "project", "fonso"]);
const PROJECT: StaticValueSpec = name("project").optional();
const FONSO: StaticValueSpec = StaticValueSpec::thing("fonso", "fonso").optional();
const SUBJECT: StaticValueSpec = name("subject");
const RESOURCE: StaticValueSpec = name("resource");
const WHAT: StaticValueSpec = name("what");
const TO: StaticValueSpec = StaticValueSpec::choice("to", &["address", "domain", "anyone"]);
const SITE: StaticValueSpec = StaticValueSpec::choice("site", &["host", "domain", "public"]);
const ADDRESS: StaticValueSpec = name("address").optional();
const DOMAIN: StaticValueSpec = name("domain").optional();
const HOST: StaticValueSpec = name("host").optional();

const fn name(key: &'static str) -> StaticValueSpec {
    StaticValueSpec::new(key, ValueType::Name)
}

macro_rules! refusal {
    ($code:literal, $about:literal, $($value:expr),+ $(,)?) => {
        StaticPhraseDefinition::new(
            $code,
            "sentence",
            concat!(
                $about,
                " The holder is who is forbidden: every_fonso means no Fonso at all, project means no Fonso in the project (project is its name), and fonso means one Fonso (fonso has its ID and displayed name).",
            ),
        )
        .with_values(&[HOLDER, PROJECT, FONSO, $($value),+])
    };
}

/// The refusal phrases, also available in [`crate::CAUSES_JSON`].
pub const PHRASES: &[StaticPhraseDefinition] = &[
    refusal!("may_not_do", "A saved refusal forbids one action without naming a target. Use what as a verb, not a noun: it is the English verb with its object, if any, starting in lowercase (for example, 'send email'). subject is the name after 'with'; only the built-in browser is left unnamed.", WHAT, SUBJECT.optional()),
    refusal!("may_not_do_at", "A saved refusal forbids one action on a website. Use what as a verb, not a noun: it is the English verb with its object, if any, starting in lowercase (for example, 'send email'). The English follows it with 'with' and the subject name if present (omitted only for the built-in browser), then the website. site is host for one host regardless of scheme or port (host), domain for it and everything below it (domain), or public for any public website (no host or domain value).", WHAT, SITE, HOST, DOMAIN, SUBJECT.optional()),
    refusal!("may_not_do_on", "A saved refusal forbids one action on a named resource other than an email destination or website. Use what as a verb, not a noun: it is the English verb with its object, if any, starting in lowercase (for example, 'send email'). subject is the name after 'with' (omitted only for the built-in browser), and resource is the target's display label.", WHAT, RESOURCE, SUBJECT.optional()),
    refusal!("may_not_do_to", "A saved refusal forbids one action directed to an email destination. Use what as a verb, not a noun: it is the English verb with its object, if any, starting in lowercase (for example, 'send email'). The English follows it with 'with' and the subject name if present (omitted only for the built-in browser), then the destination. to is address for one exact address (address), domain for anyone at that domain (domain), or anyone for any recipient (no address or domain value).", WHAT, TO, ADDRESS, DOMAIN, SUBJECT.optional()),
    refusal!("may_not_email", "A saved refusal forbids emailing a destination without naming a particular action. to is address for one exact address (address), domain for anyone at that domain (domain), or anyone for any recipient (no address or domain value). subject is the name after 'with' at the end, omitted only for the built-in browser.", TO, ADDRESS, DOMAIN, SUBJECT.optional()),
    refusal!("may_not_open", "A saved refusal forbids opening a website without naming a particular action. site is host for one host regardless of scheme or port (host), domain for it and everything below it (domain), or public for any public website (no host or domain value). subject is the name after 'with' at the end, omitted only for the built-in browser.", SITE, HOST, DOMAIN, SUBJECT.optional()),
    refusal!("may_not_use", "A saved refusal forbids using something at all, with no particular action or target. subject is the name of what must not be used, including the built-in browser when it is the subject.", SUBJECT),
    refusal!("may_not_use_on", "A saved refusal forbids using something on a named resource other than an email destination or website, with no particular action. subject is the name of what must not be used, including the built-in browser when it is the subject, and resource is the target's display label.", SUBJECT, RESOURCE),
];

/// The published registry of refusal phrases. It has no cause codes.
pub fn list() -> CauseList {
    LIST.to_list_with_phrases(PHRASES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_list_matches_the_refusal_phrase_definitions() {
        let published = CauseList::parse(crate::CAUSES_JSON).unwrap();
        assert_eq!(published.owner, "cingulate-grant");
        assert!(published.causes.is_empty());
        assert_eq!(published.phrases.len(), 8);
        assert!(published
            .phrases
            .iter()
            .all(|phrase| phrase.r#as.as_str() == "sentence"));
        assert_eq!(crate::CAUSES_JSON.as_bytes(), list().to_json().as_bytes());
    }
}
