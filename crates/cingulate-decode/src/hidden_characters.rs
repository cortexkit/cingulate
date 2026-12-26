//! Shared character sets for text on approval cards.
//!
//! Two families live here so surfaces do not drift apart:
//! - Names and commands refuse hidden characters outright. The strict name set
//!   covers control characters, bidi formatting characters and line/paragraph
//!   separators. Commands and specific names build on `is_bidi_format` and
//!   `is_strict_name_hidden` where they intentionally differ (for example,
//!   commands allow line feeds and tabs, and Persian or Hebrew marks differ).
//! - Ordinary sentences replace hidden characters with U+FFFD one for one, so a
//!   card naming an outside file, group or publisher is still shown and answered
//!   while the person can see that something odd was in its text.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use crate::ConsentRequest;

/// Shown in place of a hidden character in sentence text.
pub const REPLACEMENT: char = '\u{fffd}';

static CONTEXT_CONTROL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]").expect("Unicode category regex"));

/// Control characters, line separators, or invisible or bidirectional formatting.
pub(crate) fn has_hidden_characters(text: &str) -> bool {
    CONTEXT_CONTROL.is_match(text)
}

/// The longest name that apps show on a permission card.
pub const MAX_NAME_CHARS: usize = 64;

/// The card and its history fall back to the same id if the name isn't fit
/// to show. Exclude the whole Unicode tag block, including unassigned codes.
pub fn grant_name_fits(name: &str) -> bool {
    !name.trim().is_empty()
        && name.chars().count() <= MAX_NAME_CHARS
        && !has_hidden_characters(name)
        && !name
            .chars()
            .any(|ch| matches!(ch, '\u{e0000}'..='\u{e007f}'))
}

/// Bidi formatting characters and directional marks: U+061C, U+200E–U+200F,
/// U+202A–U+202E and U+2066–U+2069.
///
/// These are refused together on strict names. Sentence text keeps the single
/// direction marks (U+061C, U+200E, U+200F) that Hebrew and Arabic contain.
pub fn is_bidi_format(c: char) -> bool {
    matches!(
        c,
        '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

/// Strict set refused in display names: Unicode control characters (Cc),
/// bidi formatting characters (`is_bidi_format`) and U+2028/U+2029.
pub fn is_strict_name_hidden(c: char) -> bool {
    c.is_control() || is_bidi_format(c) || matches!(c, '\u{2028}' | '\u{2029}')
}

/// Whether a character is hidden in ordinary sentence text and becomes U+FFFD.
///
/// Line feeds and tabs stay where a field allows them. Joiners (U+200C, U+200D)
/// stay for Persian and Indic scripts and emoji; U+200E, U+200F and U+061C stay
/// for Hebrew and Arabic; variation selectors and tag characters stay for emoji.
pub fn is_sentence_hidden(c: char) -> bool {
    (c.is_control() && c != '\n' && c != '\t')
        || matches!(
            c,
            '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{200b}'
                | '\u{2060}'..='\u{2064}'
                | '\u{feff}'
                | '\u{00ad}'
        )
}

/// Replace every [`is_sentence_hidden`] character with U+FFFD, one for one.
pub fn replace_sentence_hidden(text: &str) -> String {
    if !text.chars().any(is_sentence_hidden) {
        return text.to_owned();
    }
    text.chars()
        .map(|c| {
            if is_sentence_hidden(c) {
                REPLACEMENT
            } else {
                c
            }
        })
        .collect()
}

/// Replace, one for one with U+FFFD, every character that could hide or reorder
/// part of a text that has to stay on one line, such as a path. Unlike in a
/// sentence, that includes line feeds, tabs and direction marks.
pub fn replace_line_hidden(text: &str) -> String {
    text.chars()
        .map(|c| {
            if is_strict_name_hidden(c) || is_sentence_hidden(c) {
                REPLACEMENT
            } else {
                c
            }
        })
        .collect()
}

impl ConsentRequest {
    /// Rewrite the display text of an ordinary filing after `validate` and the
    /// field validators have accepted the original strings.
    ///
    /// Running after validation keeps every existing refusal (control
    /// characters where refused, blank or outer-space checks, byte and character
    /// limits) on the filed bytes: U+FFFD can take three bytes where the original
    /// took one, and must not turn an accepted filing into a refused one.
    pub(crate) fn replace_hidden_in_ordinary_text(&mut self) {
        self.title = replace_sentence_hidden(&self.title);
        self.prompt = replace_sentence_hidden(&self.prompt);
        self.target.label = replace_sentence_hidden(&self.target.label);
        if let Some(no_answer) = &mut self.no_answer {
            *no_answer = replace_sentence_hidden(no_answer);
        }
        for fact in &mut self.facts {
            fact.label = replace_sentence_hidden(&fact.label);
            fact.value = replace_sentence_hidden(&fact.value);
        }
        for option in &mut self.options {
            option.label = replace_sentence_hidden(&option.label);
            if let Some(label) = &mut option.local_label {
                *label = replace_sentence_hidden(label);
            }
            if let Some(detail) = &mut option.detail {
                *detail = replace_sentence_hidden(detail);
            }
        }
        if let Some(sign_in) = &mut self.sign_in {
            sign_in.label = replace_sentence_hidden(&sign_in.label);
        }
        if let Some(preview) = &mut self.preview {
            preview.label = replace_sentence_hidden(&preview.label);
            preview.text = replace_sentence_hidden(&preview.text);
        }
        if let Some(picks) = &mut self.card_picks {
            replace_card_picks_labels(picks);
        }
        if let Some(inputs) = &mut self.inputs {
            for input in inputs {
                input.label = replace_sentence_hidden(&input.label);
            }
        }
        for author in self.explanation.iter_mut().chain(self.changes.iter_mut()) {
            author.label = replace_sentence_hidden(&author.label);
            author.text = replace_sentence_hidden(&author.text);
        }
        if let Some(warnings) = &mut self.warnings {
            for warning in warnings {
                *warning = replace_sentence_hidden(warning);
            }
        }
        if let Some(comparison) = &mut self.comparison {
            comparison.against = replace_sentence_hidden(&comparison.against);
            if let Some(note) = &mut comparison.note {
                *note = replace_sentence_hidden(note);
            }
            for row in &mut comparison.rows {
                row.label = replace_sentence_hidden(&row.label);
                if let Some(before) = &mut row.before {
                    *before = replace_sentence_hidden(before);
                }
                if let Some(after) = &mut row.after {
                    *after = replace_sentence_hidden(after);
                }
            }
        }
        if let Some(capabilities) = &mut self.capabilities {
            for row in &mut capabilities.rows {
                row.label = replace_sentence_hidden(&row.label);
                row.value = replace_sentence_hidden(&row.value);
            }
        }
        if let Some(dry_run) = &mut self.dry_run_text {
            dry_run.summary = replace_sentence_hidden(&dry_run.summary);
            for item in &mut dry_run.would {
                *item = replace_sentence_hidden(item);
            }
            for item in &mut dry_run.problems {
                *item = replace_sentence_hidden(item);
            }
        }
    }
}

fn replace_card_picks_labels(picks: &mut Value) {
    // Labels carry outside names (a chat group, a contact, a folder), where
    // invisible characters mislead most. The requester computes `picks_digest`
    // over its own original picks; Approvals and the answering apps only echo
    // and compare that opaque string and never recompute it, and answers select
    // sections and options by their unchanged ids.
    let Some(Value::Array(sections)) = picks.get_mut("sections") else {
        return;
    };
    for section in sections {
        replace_json_member(section, "label");
        let Some(Value::Array(options)) = section.get_mut("options") else {
            continue;
        };
        for option in options {
            for text in ["label", "name", "detail"] {
                replace_json_member(option, text);
            }
        }
    }
}

fn replace_json_member(object: &mut Value, key: &str) {
    if let Some(Value::String(text)) = object.get_mut(key) {
        *text = replace_sentence_hidden(text);
    }
}
