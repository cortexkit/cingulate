//! The one line that the system's "Verify it's you" window shows.
//!
//! The daemon refuses a line that isn't trimmed, is longer than 200 characters
//! or holds a character that is invisible or changes the reading order. Then no
//! window opens, and the person could never confirm, whatever they try. The
//! daemon's own rule decides here, so the two can't drift apart.

use subc_protocol::manifest::is_display_safe_char;

/// The longest line the daemon accepts, in Unicode scalar values.
pub(super) const MAX: usize = 200;

/// Make any text a line the daemon accepts, unless nothing visible is left. Each
/// refused character becomes a space, and a cut ends in an ellipsis.
pub(super) fn line(text: &str) -> String {
    let visible: String = text
        .chars()
        .map(|ch| if is_display_safe_char(ch) { ch } else { ' ' })
        .collect();
    shorten(visible.trim(), MAX)
}

/// Keep at most `limit` characters, marking a cut with an ellipsis.
pub(super) fn shorten(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_owned();
    }
    let kept: String = text.chars().take(limit.saturating_sub(1)).collect();
    format!("{}…", kept.trim_end())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invisible_and_reordering_characters_become_spaces() {
        for ch in [
            '\n', '\t', '\u{7f}', '\u{85}', '\u{61c}', '\u{180e}', '\u{200b}', '\u{200e}',
            '\u{200f}', '\u{2028}', '\u{202e}', '\u{2060}', '\u{2069}', '\u{206a}', '\u{206f}',
            '\u{feff}', '\u{fff9}', '\u{fffb}',
        ] {
            assert_eq!(
                line(&format!("Emails{ch}to Zoe")),
                "Emails to Zoe",
                "{ch:?}"
            );
            assert_eq!(line(&format!("{ch}Emails to Zoe{ch}")), "Emails to Zoe");
        }
        assert_eq!(line("\u{61c}\u{200f} \n"), "");
        assert_eq!(line("رسائل إلى زوي"), "رسائل إلى زوي");
    }

    #[test]
    fn only_a_line_over_200_characters_is_cut_and_says_so() {
        let exact = "ä".repeat(MAX);
        assert_eq!(line(&exact), exact);
        assert_eq!(line(&format!("  {exact}\n")), exact);
        assert_eq!(line(&format!("{exact}x")), format!("{}…", "ä".repeat(199)));
        // No space is left in front of the ellipsis.
        let words = format!("{} {}", "a".repeat(198), "b".repeat(50));
        assert_eq!(line(&words), format!("{}…", "a".repeat(198)));
    }
}
