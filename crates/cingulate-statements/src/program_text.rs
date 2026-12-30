// Refused in program-input paths and arguments. Keep the table fixed so apps and
// the vault agree on signed text; the test flags changes in Unicode's properties.
const HIDDEN: &[(u32, u32)] = &[
    (0x0, 0x1f),
    (0x7f, 0xa0),
    (0xad, 0xad),
    (0x34f, 0x34f),
    (0x600, 0x605),
    (0x61c, 0x61c),
    (0x6dd, 0x6dd),
    (0x70f, 0x70f),
    (0x890, 0x891),
    (0x8e2, 0x8e2),
    (0x115f, 0x1160),
    (0x1680, 0x1680),
    (0x17b4, 0x17b5),
    (0x180b, 0x180f),
    (0x2000, 0x200f),
    (0x2028, 0x202f),
    (0x205f, 0x206f),
    (0x2800, 0x2800),
    (0x3000, 0x3000),
    (0x3164, 0x3164),
    (0xfe00, 0xfe0f),
    (0xfeff, 0xfeff),
    (0xffa0, 0xffa0),
    (0xfff0, 0xfffb),
    (0x110bd, 0x110bd),
    (0x110cd, 0x110cd),
    (0x13430, 0x1343f),
    (0x1bca0, 0x1bca3),
    (0x1d173, 0x1d17a),
    (0xe0000, 0xe0fff),
];

pub(crate) fn shown_whole(text: &str) -> bool {
    text.chars().all(|ch| {
        let cp = ch as u32;
        let i = HIDDEN.partition_point(|&(_, end)| end < cp);
        HIDDEN.get(i).is_none_or(|&(start, _)| cp < start)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_table_matches_unicode_properties() {
        let hidden = regex::Regex::new(
            r"[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Zs}\p{Default_Ignorable_Code_Point}\u{2800}]",
        )
        .unwrap();
        for ch in (0..=0x10ffff).filter_map(char::from_u32) {
            let mut utf8 = [0; 4];
            let text = ch.encode_utf8(&mut utf8);
            assert_eq!(
                shown_whole(text),
                ch == ' ' || !hidden.is_match(text),
                "U+{:04X}",
                ch as u32
            );
        }
    }
}
