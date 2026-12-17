//! Temporary previews: content a person reads on the card before approving,
//! held only in the consent module's memory and never stored.
//!
//! A filing sends `transient_preview: {label, text}`. Decoding takes it out of
//! the stored request and keeps only its digest there, so the text cannot
//! reach the store, its audit or any feed through the request record.

use std::fmt;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::Refusal;

/// The filing member that carries the preview.
pub const FIELD: &str = "transient_preview";
/// Longest label, counted in Unicode scalar values.
pub const LABEL_MAX_CHARS: usize = 120;
/// Longest text, counted in bytes of the decoded UTF-8 string. JSON escaping
/// in the filing does not count.
pub const TEXT_MAX_BYTES: usize = 81_920;

/// A decoded temporary preview. `Debug` never prints the text.
#[derive(Clone, PartialEq, Eq)]
pub struct TransientPreview {
    pub label: String,
    pub text: String,
    pub complete: bool,
}

impl fmt::Debug for TransientPreview {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TransientPreview")
            .field("label_chars", &self.label.chars().count())
            .field("text_bytes", &self.text.len())
            .finish()
    }
}

impl TransientPreview {
    /// Lowercase hex SHA-256 of the RFC 8785 bytes of `{"label":…,"text":…}`.
    pub fn digest(&self) -> String {
        let bytes = serde_jcs::to_vec(&json!({"label": self.label, "text": self.text}))
            .expect("a label and text always canonicalize");
        format!("{:x}", Sha256::digest(bytes))
    }

    /// The text's size in bytes of UTF-8, as shown in the card's marker.
    pub fn bytes(&self) -> usize {
        self.text.len()
    }

    /// Remove and check the filing's `transient_preview` member. Refusals name
    /// the field and the rule, never the label or text. The caller checks that
    /// the card kind admits a preview.
    pub(crate) fn take(body: &mut Value) -> Result<Option<Self>, Refusal> {
        let Some(object) = body.as_object_mut() else {
            return Ok(None);
        };
        if object.contains_key("preview_digest") {
            return Err(invalid(
                "preview_digest is set by Approvals; file transient_preview instead",
            ));
        }
        if object.contains_key("preview_complete") {
            return Err(invalid(
                "preview_complete is set by Approvals; file transient_preview.complete instead",
            ));
        }
        let Some(value) = object.remove(FIELD) else {
            return Ok(None);
        };
        if object.get("kind").and_then(Value::as_str) != Some("consent") {
            return Err(invalid("transient_preview requires consent kind"));
        }
        if object.contains_key("preview") {
            return Err(invalid(
                "transient_preview and preview are mutually exclusive",
            ));
        }
        let preview = Self::from_value(value)?;
        let labels = preview.label.chars().count();
        if !(1..=LABEL_MAX_CHARS).contains(&labels) {
            return Err(invalid(
                "transient_preview.label must be 1 to 120 characters",
            ));
        }
        if preview.label.chars().any(char::is_control) {
            return Err(invalid(
                "transient_preview.label must not contain control characters",
            ));
        }
        if !(1..=TEXT_MAX_BYTES).contains(&preview.text.len()) {
            return Err(invalid(
                "transient_preview.text must be 1 to 81920 bytes of UTF-8",
            ));
        }
        Ok(Some(preview))
    }

    fn from_value(value: Value) -> Result<Self, Refusal> {
        let shape = || {
            invalid("transient_preview must be an object with only string label and text members")
        };
        let Value::Object(mut object) = value else {
            return Err(shape());
        };
        let member = |name: &str, object: &mut Map<String, Value>| match object.remove(name) {
            Some(Value::String(value)) => Ok(value),
            _ => Err(shape()),
        };
        let label = member("label", &mut object)?;
        let text = member("text", &mut object)?;
        let complete = match object.remove("complete") {
            Some(Value::Bool(true)) => true,
            Some(_) => {
                return Err(invalid(
                    "transient_preview.complete must be true or omitted",
                ))
            }
            None => false,
        };
        if !object.is_empty() {
            return Err(shape());
        }
        Ok(Self {
            label,
            text,
            complete,
        })
    }
}

/// Check the raw options before any dedicated card kind normalizes them away.
pub(crate) fn validate_once(body: &Value, complete: bool) -> Result<(), Refusal> {
    let Some(options) = body.get("options").and_then(Value::as_array) else {
        return Ok(());
    };
    let mut seen = false;
    for option in options {
        let Some(once) = option.get("once") else {
            continue;
        };
        if once != &Value::Bool(true) {
            return Err(invalid("options[].once must be true or omitted"));
        }
        if body.get("kind").and_then(Value::as_str) != Some("consent") {
            return Err(invalid("options[].once requires consent kind"));
        }
        if seen {
            return Err(invalid("at most one option may carry options[].once"));
        }
        if option.get("effect").and_then(Value::as_str) != Some("grant") {
            return Err(invalid("options[].once requires effect grant"));
        }
        if !complete {
            return Err(invalid(
                "options[].once requires transient_preview.complete: true",
            ));
        }
        seen = true;
    }
    Ok(())
}

fn invalid(message: &'static str) -> Refusal {
    Refusal::new("elicitation_invalid_request", message).reason("transient_preview_invalid")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(preview: Value) -> Value {
        json!({"kind": "consent", FIELD: preview})
    }

    #[test]
    fn digest_is_sha256_of_the_canonical_label_and_text() {
        let preview = TransientPreview {
            label: "Draft".into(),
            text: "To: a@example.com\n\tHi \"there\" é".into(),
            complete: true,
        };
        // RFC 8785 sorts members and escapes only what JSON requires.
        let canonical =
            "{\"label\":\"Draft\",\"text\":\"To: a@example.com\\n\\tHi \\\"there\\\" é\"}";
        assert_eq!(
            preview.digest(),
            format!("{:x}", Sha256::digest(canonical.as_bytes()))
        );
        assert_eq!(preview.bytes(), preview.text.len());
    }

    #[test]
    fn debug_shows_sizes_not_content() {
        let preview = TransientPreview {
            label: "Draft".into(),
            text: "secret body".into(),
            complete: false,
        };
        let debug = format!("{preview:?}");
        assert!(
            !debug.contains("secret body") && !debug.contains("Draft"),
            "{debug}"
        );
    }

    #[test]
    fn take_removes_the_member_and_keeps_line_breaks_and_tabs() {
        let mut value = body(json!({"label": "Draft", "text": "a\n\tb\r\n"}));
        let preview = TransientPreview::take(&mut value).unwrap().unwrap();
        assert_eq!(preview.text, "a\n\tb\r\n");
        assert!(value.get(FIELD).is_none());
    }

    #[test]
    fn completeness_and_once_accept_only_literal_true_when_present() {
        let hidden = "PRIVATE-6eff";
        for value in [
            Value::Null,
            json!(false),
            json!(1),
            json!(hidden),
            json!([]),
            json!({}),
        ] {
            let mut request = body(json!({"label": hidden, "text": hidden, "complete": value}));
            let error = TransientPreview::take(&mut request).unwrap_err();
            assert_eq!(error.code, "elicitation_invalid_request");
            assert_eq!(
                error.message,
                "transient_preview.complete must be true or omitted"
            );

            let request =
                json!({"kind": "consent", "options": [{"effect": "grant", "once": value}]});
            let error = validate_once(&request, true).unwrap_err();
            assert_eq!(error.code, "elicitation_invalid_request");
            assert_eq!(error.message, "options[].once must be true or omitted");
        }
        let mut request = body(json!({"label": hidden, "text": hidden, "complete": true}));
        assert!(
            TransientPreview::take(&mut request)
                .unwrap()
                .unwrap()
                .complete
        );
        let request = json!({"kind": "consent", "options": [{"effect": "grant", "once": true}]});
        assert!(validate_once(&request, true).is_ok());
    }

    #[test]
    fn once_is_only_one_generic_grant_with_a_complete_preview() {
        let grant = json!({"effect": "grant", "once": true});
        for (kind, options, complete, expected) in [
            (
                "package",
                json!([grant]),
                true,
                "options[].once requires consent kind",
            ),
            (
                "consent",
                json!([grant, grant]),
                true,
                "at most one option may carry options[].once",
            ),
            (
                "consent",
                json!([{"effect": "decline", "once": true}]),
                true,
                "options[].once requires effect grant",
            ),
            (
                "consent",
                json!([grant]),
                false,
                "options[].once requires transient_preview.complete: true",
            ),
        ] {
            let request = json!({"kind": kind, "options": options});
            let error = validate_once(&request, complete).unwrap_err();
            assert_eq!(error.code, "elicitation_invalid_request");
            assert_eq!(error.message, expected);
        }
    }

    #[test]
    fn text_limit_counts_decoded_bytes() {
        // Quotes need JSON escapes but count one byte each once decoded.
        let text = "\"".repeat(TEXT_MAX_BYTES);
        let mut value = body(json!({"label": "Draft", "text": text}));
        assert!(TransientPreview::take(&mut value).unwrap().is_some());
        let mut value = body(json!({"label": "Draft", "text": "\"".repeat(TEXT_MAX_BYTES + 1)}));
        let error = TransientPreview::take(&mut value).unwrap_err();
        assert_eq!(
            error.message,
            "transient_preview.text must be 1 to 81920 bytes of UTF-8"
        );
    }

    #[test]
    fn refusals_name_the_field_and_never_quote_content() {
        let marker = "MARKER-7f3a";
        for (preview, extra, message) in [
            (
                json!({"label": marker, "text": ""}),
                None,
                "transient_preview.text must be 1 to 81920 bytes of UTF-8",
            ),
            (
                json!({"label": "", "text": marker}),
                None,
                "transient_preview.label must be 1 to 120 characters",
            ),
            (
                json!({"label": "x".repeat(121), "text": marker}),
                None,
                "transient_preview.label must be 1 to 120 characters",
            ),
            (
                json!({"label": "a\nb", "text": marker}),
                None,
                "transient_preview.label must not contain control characters",
            ),
            (
                json!({"label": "Draft", "text": marker, "other": marker}),
                None,
                "transient_preview must be an object with only string label and text members",
            ),
            (
                json!({"label": "Draft", "text": 7}),
                None,
                "transient_preview must be an object with only string label and text members",
            ),
            (
                json!(marker),
                None,
                "transient_preview must be an object with only string label and text members",
            ),
            (
                json!({"label": "Draft", "text": marker}),
                Some(("preview", json!({"label": "x", "text": marker}))),
                "transient_preview and preview are mutually exclusive",
            ),
            (
                json!({"label": "Draft", "text": marker}),
                Some(("preview_digest", json!(marker))),
                "preview_digest is set by Approvals; file transient_preview instead",
            ),
        ] {
            let mut value = body(preview);
            if let Some((key, extra)) = extra {
                value[key] = extra;
            }
            let error = TransientPreview::take(&mut value).unwrap_err();
            assert_eq!(error.code, "elicitation_invalid_request");
            assert_eq!(error.message, message);
            assert!(!error.to_string().contains(marker));
        }
        let mut value = json!({"kind": "secret_use", FIELD: {"label": "Draft", "text": marker}});
        assert_eq!(
            TransientPreview::take(&mut value).unwrap_err().message,
            "transient_preview requires consent kind"
        );
    }
}
