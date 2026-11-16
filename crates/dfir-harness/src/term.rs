//! Text that came from a model, a server or a log, as it may be written to a terminal: a control character is
//! shown as `\xHH`, never sent, so that such text cannot move the cursor, recolour or retitle the terminal.

/// For one line: every control character is escaped, newline and tab as `\n` and `\t`.
pub fn line(text: &str) -> String {
    escape(text, false)
}

/// For text of several lines: newline and tab are kept.
#[allow(dead_code, reason = "print mode on a terminal, from stage 5")]
pub fn block(text: &str) -> String {
    escape(text, true)
}

fn escape(text: &str, keep_layout: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '\n' | '\t' if keep_layout => out.push(character),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            // C0, DEL and C1 (U+0080..U+009F, which terminals may read as escape sequences).
            control if control.is_control() => out.push_str(&format!("\\x{:02x}", u32::from(control))),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_characters_are_shown_and_never_sent() {
        assert_eq!(line("a\u{1b}[31mb\u{7}\u{7f}\u{9b}c"), "a\\x1b[31mb\\x07\\x7f\\x9bc");
        assert_eq!(line("one\ttwo\r\nthree"), "one\\ttwo\\r\\nthree");
        assert_eq!(block("one\ttwo\r\nthree\u{1b}"), "one\ttwo\\r\nthree\\x1b");
        assert_eq!(line("grüße €"), "grüße €");
    }
}
