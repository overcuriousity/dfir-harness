//! Text on its way to the screen: made harmless, wrapped by display width, scanned for citations.

use std::ops::Range;

use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

const REPLACEMENT: char = '\u{fffd}';
/// What marks a citation of a result that does not exist, inside its brackets: `[t99✖]`.
pub const MISSING: char = '✖';

/// Text from a model, a tool or a log as it may be drawn: a control character becomes its picture, and a
/// character that would reorder text, or that takes no room and so hides text, becomes U+FFFD. Newlines stay; a tab becomes four spaces.
pub fn sanitise(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '\n' => out.push('\n'),
            '\t' => out.push_str("    "),
            '\u{7f}' => out.push('␡'),
            c0 if u32::from(c0) < 0x20 => out.push(char::from_u32(0x2400 + u32::from(c0)).unwrap_or(REPLACEMENT)),
            '\u{80}'..='\u{9f}'
            | '\u{ad}'
            | '\u{61c}'
            | '\u{180e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{206a}'..='\u{206f}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e007f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}' => out.push(REPLACEMENT),
            other => out.push(other),
        }
    }
    out
}

/// `sanitise`, for text that has to stay on one line: a newline becomes its picture too.
pub fn one_line(text: &str) -> String {
    sanitise(text).replace('\n', "␊")
}

/// The columns `text` takes on one row.
pub fn width(text: &str) -> usize {
    text.graphemes(true).map(UnicodeWidthStr::width).sum()
}

/// The rows of `text` at `width` columns: a line breaks at its last space when it has one after its
/// indentation, else where the row is full. Line breaks and blank lines are kept.
pub fn wrap(text: &str, width: u16) -> Vec<String> {
    let columns = usize::from(width).max(1);
    text.split('\n').flat_map(|line| rows(line, columns).into_iter().map(|range| line[range].to_owned())).collect()
}

/// The byte ranges of `line`'s rows at `columns`; the space a row breaks at belongs to neither row.
pub fn rows(line: &str, columns: usize) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let (mut start, mut end, mut used) = (0, 0, 0);
    let mut last_space: Option<usize> = None;
    for (at, grapheme) in line.grapheme_indices(true) {
        let wide = UnicodeWidthStr::width(grapheme);
        if used + wide > columns && end > start {
            if grapheme == " " {
                out.push(start..end);
                (start, end, used, last_space) = (at + 1, at + 1, 0, None);
                continue;
            }
            match last_space.filter(|space| !line[start..*space].trim().is_empty()) {
                Some(space) => {
                    out.push(start..space);
                    start = space + 1;
                    used = width(&line[start..end]);
                }
                None => {
                    out.push(start..end);
                    (start, used) = (end, 0);
                }
            }
            last_space = None;
        }
        if grapheme == " " {
            last_space = Some(at);
        }
        end = at + grapheme.len();
        used += wide;
    }
    out.push(start..end);
    out
}

/// `text` on one row of `columns`, ending in `…` when it does not fit.
pub fn cut(text: &str, columns: usize) -> String {
    if width(text) <= columns {
        return text.to_owned();
    }
    let mut out = String::new();
    let mut used = 0;
    for grapheme in text.graphemes(true) {
        let wide = UnicodeWidthStr::width(grapheme);
        if used + wide + 1 > columns {
            break;
        }
        out.push_str(grapheme);
        used += wide;
    }
    if columns > 0 {
        out.push('…');
    }
    out
}

/// Byte range and id of every `[t<digits>]`.
pub fn citations(text: &str) -> Vec<(Range<usize>, String)> {
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(start) = text[at..].find("[t").map(|offset| at + offset) {
        let digits = bytes[start + 2..].iter().take_while(|byte| byte.is_ascii_digit()).count();
        let end = start + 2 + digits;
        if digits > 0 && bytes.get(end) == Some(&b']') {
            found.push((start..end + 1, text[start + 1..end].to_owned()));
            at = end + 1;
        } else {
            at = start + 2;
        }
    }
    found
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn control_characters_are_replaced_by_visible_placeholders() {
        assert_eq!(sanitise("a\x1b[31mb\x07c\rd"), "a␛[31mb␇c␍d");
        assert_eq!(sanitise("tab\there\nnext"), "tab    here\nnext");
        assert_eq!(sanitise("\u{202e}x\u{200b}"), "\u{fffd}x\u{fffd}");
        assert_eq!(sanitise("\x7f\u{9b}31m\u{2028}"), "␡\u{fffd}31m\u{fffd}");
    }

    #[test]
    fn characters_that_take_no_room_are_made_visible() {
        // Text a model would read and an examiner would not see.
        for hidden in [
            '\u{ad}',
            '\u{180e}',
            '\u{2060}',
            '\u{2064}',
            '\u{206a}',
            '\u{fff9}',
            '\u{e0001}',
            '\u{e0041}',
            '\u{e007f}',
        ] {
            assert_eq!(sanitise(&format!("a{hidden}b")), "a\u{fffd}b", "{:x}", u32::from(hidden));
        }
    }

    #[test]
    fn printable_unicode_is_left_alone() {
        assert_eq!(sanitise("grüße 日本語 e\u{301}"), "grüße 日本語 e\u{301}");
    }

    #[test]
    fn text_wraps_at_spaces_by_display_width() {
        assert_eq!(wrap("日本語 abc def", 8), ["日本語", "abc def"]);
        assert_eq!(wrap("abcdefghij", 4), ["abcd", "efgh", "ij"]);
    }

    #[test]
    fn wrapping_keeps_line_breaks_blank_lines_and_indentation() {
        assert_eq!(wrap("one\n\n  two three", 9), ["one", "", "  two", "three"]);
        assert_eq!(wrap("", 9), [""]);
    }

    #[test]
    fn a_width_too_small_for_a_character_still_makes_progress() {
        assert_eq!(wrap("日本", 1), ["日", "本"]);
        assert_eq!(wrap("ab", 0), ["a", "b"]);
    }

    #[test]
    fn a_combining_mark_stays_with_its_letter() {
        assert_eq!(wrap("e\u{301}e\u{301}e\u{301}", 2), ["e\u{301}e\u{301}", "e\u{301}"]);
        assert_eq!(width("e\u{301}日"), 3);
    }

    #[test]
    fn citations_are_found_with_their_ranges() {
        assert_eq!(
            citations("see [t12] and [t3], not [x1] or [t]"),
            vec![(4..9, "t12".to_string()), (14..18, "t3".to_string())]
        );
    }

    #[test]
    fn a_line_is_cut_to_a_width_with_an_ellipsis() {
        assert_eq!(cut("abcdef", 4), "abc…");
        assert_eq!(cut("abcd", 4), "abcd");
        assert_eq!(cut("日本語", 5), "日本…");
        assert_eq!(cut("abc", 0), "");
    }
}
